import test from 'node:test';
import assert from 'node:assert/strict';
import { createEnigmTransparencyVerifier } from '../src/sdk/index.ts';
import { buildProof } from './fixtures/transparency.ts';
const setup=(configuration:Record<string,unknown>={})=>{
 const rows=new Map<string,string>();
 const store={read:async(key:string)=>rows.get(key)??null,write:async(key:string,value:string)=>{rows.set(key,value);},delete:async(key:string)=>{rows.delete(key);},exclusive:async<T>(_id:string,action:()=>Promise<T>)=>action()};
 return {rows,verifier:createEnigmTransparencyVerifier({store,origin:'keys.localhost/v1',logPublicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=',witnesses:[],quorum:0,fetchConsistencyProof:async()=>({version:1,oldSize:1,newSize:2,proof:[]}),...configuration})};
};
test('invalid checkpoint consistency is rejected before durable advance',async()=>{
 const {rows,verifier}=setup();await verifier.verifyIdentity({accountId:'local',...buildProof()});
 const before=JSON.stringify([...rows]);
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...buildProof(2)}),/INVALID_CONSISTENCY_PROOF/);
 assert.equal(JSON.stringify([...rows]),before);
});
test('missing witness quorum cannot bootstrap trust and invalid quorum configuration fails closed',async()=>{
 const options={witnesses:[{name:'witness.test/v1',publicKey:encodeBase64(new Uint8Array(32).fill(12))}],quorum:1};
 const {rows,verifier}=setup(options);
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...buildProof()}),/WITNESS_QUORUM_UNAVAILABLE/);
 assert.equal(rows.size,0);
 assert.throws(()=>setup({quorum:1}),/INVALID_WITNESS_CONFIGURATION/);
});
test('trust reset shares the account lock with checkpoint acceptance', async () => {
 let locked = false;
 const store = {
  read: async () => null,
  write: async () => {},
  delete: async () => { assert.equal(locked, true, 'delete must hold account lock'); },
  exclusive: async <T>(id: string, action: () => Promise<T>) => {
   assert.equal(id, 'local'); locked = true;
   try { return await action(); } finally { locked = false; }
  },
 };
 const verifier = createEnigmTransparencyVerifier({store,origin:'keys.localhost/v1',logPublicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=',witnesses:[],quorum:0,fetchConsistencyProof:async()=>null});
 await verifier.deleteState('local');
});

import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, utf8, encodeBase64, decodeBase64, c2spCheckpointText, encodeC2spWitnessTimestamp } from '../src/index.ts';
const witnessed = (fixture: ReturnType<typeof buildProof>) => {
 const secret=new Uint8Array(32).fill(12), publicKey=ed25519.getPublicKey(secret), name='witness.test/v1', timestamp=1_800_000_000;
 const checkpoint={origin:'keys.localhost/v1',size:fixture.proof.treeSize,rootHash:decodeBase64(fixture.proof.rootHash)};
 const keyId=sha256(concat(utf8(name),Uint8Array.of(10,4),publicKey)).slice(0,4);
 const signature=ed25519.sign(utf8(`cosignature/v1\ntime ${timestamp}\n${c2spCheckpointText(checkpoint)}`),secret);
 const line=`— ${name} ${encodeBase64(concat(keyId,encodeC2spWitnessTimestamp(timestamp),signature))}\n`;
 fixture.proof.witnessCosignatures=[line];fixture.proof.stateAnchor.witnessCosignatures=[line];
 return {name,publicKey:encodeBase64(publicKey)};
};
test('witnesses are counted once and loss of quorum permits only previously witnessed identities',async()=>{
 const fixture=buildProof();const witness=witnessed(fixture);
 const {verifier,rows}=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000});
 assert.equal((await verifier.verifyIdentity({accountId:'local',...fixture})).verified,1);
 const uncosigned=buildProof();
 assert.equal((await verifier.verifyIdentity({accountId:'local',...uncosigned})).quorumMet,false);
 assert.ok(rows.size>0);
 const fresh=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000});
 await assert.rejects(fresh.verifier.verifyIdentity({accountId:'local',...uncosigned}),/WITNESS_QUORUM_UNAVAILABLE/);
 assert.throws(()=>setup({witnesses:[witness,witness],quorum:1}),/INVALID_WITNESS_CONFIGURATION/);
});
test('witness quorum requires distinct authorities and excludes the log key',()=>{
 const fixture=buildProof();const witness=witnessed(fixture);
 const otherKey=encodeBase64(ed25519.getPublicKey(new Uint8Array(32).fill(13)));
 assert.throws(()=>setup({witnesses:[witness,{...witness,name:'witness.test/v2'}],quorum:2}),/INVALID_WITNESS_CONFIGURATION/);
 assert.throws(()=>setup({witnesses:[witness,{name:witness.name,publicKey:otherKey}],quorum:1}),/INVALID_WITNESS_CONFIGURATION/);
 assert.throws(()=>setup({witnesses:[{name:'log-as-witness',publicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo='}],quorum:1}),/INVALID_WITNESS_CONFIGURATION/);
 assert.throws(()=>setup({origin:'keys.\ud800',witnesses:[],quorum:0}),/INVALID_WITNESS_CONFIGURATION/);
});
test('transparency trust configuration is immutable after verifier construction',async()=>{
 const fixture=buildProof();const witness=witnessed(fixture);const rows=new Map<string,string>();
 const store={read:async(key:string)=>rows.get(key)??null,write:async(key:string,value:string)=>{rows.set(key,value);},delete:async(key:string)=>{rows.delete(key);},exclusive:async<T>(_id:string,action:()=>Promise<T>)=>action()};
 const options={store,origin:'keys.localhost/v1',logPublicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=',witnesses:[witness],quorum:1,now:()=>1_800_000_000_000,fetchConsistencyProof:async()=>({version:1,oldSize:1,newSize:2,proof:[]})};
 const verifier=createEnigmTransparencyVerifier(options);
 options.quorum=0;options.origin='attacker.invalid/v1';options.logPublicKey=witness.publicKey;
 options.witnesses[0]!.name='attacker.invalid/witness';options.witnesses=[];
 const result=await verifier.verifyIdentity({accountId:'local',...fixture});
 assert.equal(result.required,1);assert.equal(result.verified,1);assert.equal(result.quorumMet,true);
});
test('oversized and malformed identity proofs cannot write trust',async()=>{
 for(const mutate of [
  (proof:ReturnType<typeof buildProof>['proof'])=>{proof.inclusionProof=Array(64).fill(encodeBase64(new Uint8Array(32)));},
  (proof:ReturnType<typeof buildProof>['proof'])=>{proof.stateMembership.path=Array(129).fill({side:'LEFT',parentIdentityKeyCommitment:encodeBase64(new Uint8Array(32)),parentEventPayloadCommitment:encodeBase64(new Uint8Array(32)),parentAction:'ACTIVATE',siblingHash:encodeBase64(new Uint8Array(32))});},
  (proof:ReturnType<typeof buildProof>['proof'])=>{proof.stateMembership.path=[{side:'INVALID',parentIdentityKeyCommitment:encodeBase64(new Uint8Array(32)),parentEventPayloadCommitment:encodeBase64(new Uint8Array(32)),parentAction:'ACTIVATE',siblingHash:encodeBase64(new Uint8Array(32))}];},
 ]) {
  const {verifier,rows}=setup();const fixture=buildProof();mutate(fixture.proof);
  await assert.rejects(verifier.verifyIdentity({accountId:'local',...fixture}));assert.equal(rows.size,0);
 }
});
test('trust capacity and failed checkpoint persistence reject acceptance',async()=>{
 const fixture=buildProof();const witness=witnessed(fixture);
 const {verifier,rows}=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000});
 const identities=Array.from({length:4096},(_,n)=>{const value=new Uint8Array(32);new DataView(value.buffer).setUint32(0,n);return encodeBase64(value);});
 // Establish a checkpoint, then fill trust to capacity with other identities in both storage
 // layouts: inside the checkpoint record, and the legacy separate trust row.
 await verifier.verifyIdentity({accountId:'local',...fixture});
 const checkpointKey=[...rows.keys()].find((key)=>key.startsWith('checkpoint:'))!;
 const trustKey=`trust:${Buffer.from(sha256(utf8('local'))).toString('hex')}`;
 const checkpoint=JSON.parse(rows.get(checkpointKey)!);
 rows.set(checkpointKey,JSON.stringify({...checkpoint,trustedIdentities:identities}));
 let before=JSON.stringify([...rows]);
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...fixture}),/TRUSTED_IDENTITY_CAPACITY/);assert.equal(JSON.stringify([...rows]),before);
 const {trustedIdentities:_trusted,...legacyCheckpoint}=checkpoint;
 rows.set(checkpointKey,JSON.stringify(legacyCheckpoint));rows.set(trustKey,JSON.stringify(identities));
 before=JSON.stringify([...rows]);
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...fixture}),/TRUSTED_IDENTITY_CAPACITY/);assert.equal(JSON.stringify([...rows]),before);
 const failed=setup({store:{read:async()=>null,write:async()=>{throw new Error('storage unavailable');},delete:async()=>{},exclusive:async<T>(_id:string,action:()=>Promise<T>)=>action()}});
 await assert.rejects(failed.verifier.verifyIdentity({accountId:'local',...buildProof()}),/storage unavailable/);
});

test('historical witness signatures cannot bootstrap new trust beyond the freshness window', async () => {
 const fixture = buildProof(); const witness = witnessed(fixture);
 const { verifier, rows } = setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000 + 10 * 365 * 86400 * 1000});
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...fixture}),/WITNESS_QUORUM_UNAVAILABLE/);
 assert.equal(rows.size,0);
});
test('configured witness freshness includes its exact boundary and rejects older signatures', async () => {
 const fixture = buildProof(); const witness = witnessed(fixture);
 const configuration = {witnesses:[witness],quorum:1,maximumWitnessAgeSeconds:100};
 await setup({...configuration,now:()=>1_800_000_100_000}).verifier.verifyIdentity({accountId:'local',...fixture});
 await assert.rejects(setup({...configuration,now:()=>1_800_000_101_000}).verifier.verifyIdentity({accountId:'local',...fixture}),/WITNESS_QUORUM_UNAVAILABLE/);
 for (const maximumWitnessAgeSeconds of [0,-1,Infinity,1.5]) {
  assert.throws(()=>setup({...configuration,maximumWitnessAgeSeconds}),/INVALID_WITNESS_CONFIGURATION/);
 }
});

test('stale witnesses preserve only explicit prior-identity continuity, not fresh quorum', async () => {
 const fixture=buildProof(); const witness=witnessed(fixture);
 let now=1_800_000_000_000;
 const {verifier}=setup({witnesses:[witness],quorum:1,now:()=>now,maximumWitnessAgeSeconds:100});
 assert.equal((await verifier.verifyIdentity({accountId:'local',...fixture})).quorumMet,true);
 now+=101_000;
 const result=await verifier.verifyIdentity({accountId:'local',...fixture});
 assert.equal(result.quorumMet,false);
 assert.equal(result.verified,0);
});

test('required fresh quorum rejects stale prior trust before checkpoint persistence', async () => {
 const fixture=buildProof();const witness=witnessed(fixture);let now=1_800_000_000_000;
 const {verifier,rows}=setup({witnesses:[witness],quorum:1,now:()=>now,maximumWitnessAgeSeconds:100});
 await verifier.verifyIdentity({accountId:'local',...fixture});const before=JSON.stringify([...rows]);now+=101_000;
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...fixture,requireFreshWitnesses:true}),/WITNESS_QUORUM_UNAVAILABLE/);
 assert.equal(JSON.stringify([...rows]),before);
});

test('required fresh quorum cannot be satisfied by a zero-witness configuration', async () => {
 const {verifier,rows}=setup();
 await assert.rejects(verifier.verifyIdentity({accountId:'local',...buildProof(),requireFreshWitnesses:true}),/WITNESS_QUORUM_UNAVAILABLE/);
 assert.equal(rows.size,0);
 const witness={name:'witness.test/v1',publicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo='};
 assert.throws(()=>setup({witnesses:Array.from({length:16},(_,i)=>({...witness,name:`witness-${i}`})),quorum:1}),/INVALID_WITNESS_CONFIGURATION/);
});

test('trust is stored with its checkpoint and never survives without it',async()=>{
 const fixture=buildProof();const witness=witnessed(fixture);
 const trustKey=`trust:${Buffer.from(sha256(utf8('local'))).toString('hex')}`;
 const {verifier,rows}=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000});
 await verifier.verifyIdentity({accountId:'local',...fixture});
 // One record holds the checkpoint and the trust it established: no separate write can be lost.
 assert.equal(rows.size,1);assert.ok([...rows.keys()][0]!.startsWith('checkpoint:'));
 const checkpointKey=[...rows.keys()][0]!;
 const trusted=JSON.parse(rows.get(checkpointKey)!).trustedIdentities as string[];
 assert.deepEqual(trusted,[fixture.proof.event.identityKeyCommitment]);
 // A legacy trust row whose checkpoint is gone (an interrupted reset) grants no trust: without
 // fresh witnesses the identity is refused instead of accepted as previously trusted.
 rows.delete(checkpointKey);rows.set(trustKey,JSON.stringify(trusted));
 const stale=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000+86_401_000});
 for(const [key,value] of rows) stale.rows.set(key,value);
 await assert.rejects(stale.verifier.verifyIdentity({accountId:'local',...fixture}),/WITNESS_QUORUM_UNAVAILABLE/);
});

test('resetting legacy trust moves it under the checkpoint before deleting either record',async()=>{
 const fixture=buildProof();const witness=witnessed(fixture);
 const trustKey=`trust:${Buffer.from(sha256(utf8('local'))).toString('hex')}`;
 const {verifier,rows}=setup({witnesses:[witness],quorum:1,now:()=>1_800_000_000_000});
 await verifier.verifyIdentity({accountId:'local',...fixture});
 const checkpointKey=[...rows.keys()].find((key)=>key.startsWith('checkpoint:'))!;
 const {trustedIdentities:_stored,...legacyCheckpoint}=JSON.parse(rows.get(checkpointKey)!);
 const trustedIdentities=[fixture.proof.event.identityKeyCommitment];
 // Legacy layout (checkpoint plus a separate trust row), and a store whose first delete fails.
 const legacyRows=new Map([[checkpointKey,JSON.stringify(legacyCheckpoint)],[trustKey,JSON.stringify(trustedIdentities)]]);
 let failDelete=true;
 const store={read:async(key:string)=>legacyRows.get(key)??null,write:async(key:string,value:string)=>{legacyRows.set(key,value);},
  delete:async(key:string)=>{if(failDelete){failDelete=false;throw new Error('interrupted');}legacyRows.delete(key);},
  exclusive:async<T>(_id:string,action:()=>Promise<T>)=>action()};
 const legacy=createEnigmTransparencyVerifier({store,origin:'keys.localhost/v1',logPublicKey:'Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=',witnesses:[witness],quorum:1,now:()=>1_800_000_000_000,fetchConsistencyProof:async()=>null});
 await assert.rejects(legacy.deleteState('local'),/interrupted/);
 // The interrupted reset left a consistent state: trust lives under the surviving checkpoint.
 assert.deepEqual(JSON.parse(legacyRows.get(checkpointKey)!).trustedIdentities,trustedIdentities);
 // Retrying completes the reset and removes both records.
 await legacy.deleteState('local');
 assert.equal(legacyRows.size,0);
});
