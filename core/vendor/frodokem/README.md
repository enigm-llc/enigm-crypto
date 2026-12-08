# FrodoKEM

Reference implementation of FrodoKEM by its authors, from
https://github.com/microsoft/PQCrypto-LWEKE at commit
e1edeb3af1fae0d5727683bd2f5465280ec2437a, MIT licence (see `LICENSE`).

Only the files needed for FrodoKEM-1344 with AES matrix generation are kept.

One change is made to them: `ct_verify` and `ct_select` in
`FrodoKEM/src/util.c` pass the selector through a value barrier. Without it,
recent Clang versions at some optimization levels compile the selection of
the implicit-rejection value into a conditional load that depends on whether
decapsulation succeeded (liboqs advisory GHSA-5c97-hp95-vg56, fixed there in
0.16.0). The reference repository does not carry the fix at this commit. AES and the random source are supplied by the Rust side
(`src/frodo.rs`) through the declarations in `common/aes/aes.h` and
`common/random/random.h`.

`scripts/check-constant-time.sh` compiles the end of decapsulation with these
helpers in one unit, for x86-64 and ARM64 and every optimisation level, and
fails if the selection has become a conditional move or select. With Clang 21
the unmodified reference code fails that check at -O1, -O2, -O3 and -Os on
both architectures; with the change it passes at every level.
