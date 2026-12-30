import {decodeBase64, encodeBase64} from '../core/base64.js';
import type {DriverOptions} from './driver.js';
import type {Accepted} from './service.js';
import {frame, number, toNumber, unframe} from './wire.js';

const STORAGE = 'accepted-reports';

const encode = (report: Accepted): string =>
  encodeBase64(frame([report.device.accountId, report.device.deviceId, number(report.epoch)]));

const decode = (record: string): Accepted => {
  const [accountId, deviceId, epoch, ...rest] = unframe(decodeBase64(record));
  if (!accountId || accountId.length < 16 || accountId.length > 64 || deviceId?.length !== 16 || !epoch || rest.length) {
    throw new Error('Invalid acceptance report.');
  }
  return {device: {accountId, deviceId}, epoch: toNumber(epoch)};
};

/**
 * Acceptance reports the service handed over and the core has not recorded yet. The service
 * hands each report over once, so it is written here as soon as it arrives and removed only
 * after the core recorded it: a pump that stops or a process that ends leaves it for the next
 * pump. Recording a report twice is harmless. A single writer owns this device journal.
 */
export class AcceptanceJournal {
  constructor(private readonly host: DriverOptions) {}

  private async read(): Promise<Accepted[]> {
    const raw = await this.host.load(STORAGE);
    const reports: Accepted[] = [];
    for (const record of raw ? raw.split('.') : []) {
      try {
        reports.push(decode(record));
      } catch {
        // A record that does not decode can never be recorded: it leaves the journal instead of
        // stopping every later report.
      }
    }
    return reports;
  }

  private async write(reports: readonly Accepted[]): Promise<void> {
    await this.host.save(STORAGE, reports.map(encode).join('.'));
  }

  /** Keeps reports just taken from the service, after those already waiting. */
  async add(reports: readonly Accepted[]): Promise<void> {
    if (reports.length) await this.write([...await this.read(), ...reports]);
  }

  /** Records the waiting reports in order; one that fails stays first for the next attempt. */
  async record(apply: (report: Accepted) => Promise<void>): Promise<void> {
    for (;;) {
      const [first] = await this.read();
      if (!first) return;
      await apply(first);
      // Read again before writing, so that only the report just recorded leaves the journal.
      await this.write((await this.read()).slice(1));
    }
  }
}
