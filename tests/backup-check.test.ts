import { describe, expect, it } from 'vitest';

import {
  assertMetaAddressMatchesBackup,
  backupCheckChecksum,
  createBackupCheck,
  deriveBackup,
  encodeBackupCheckText,
  parseBackupCheckText,
  StealthError,
  verifyBackupCheck,
  type BackupCheck,
} from '../src/index.ts';
import { fromHex, toHex } from '../src/bytes.ts';

const E = fromHex('0x68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c');
const OTHER_E = new Uint8Array(32).fill(0x42);
const ACCOUNT = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof StealthError ? e.code : 'other';
  }
  return undefined;
}

describe('backup check: checksum covers the public meta-address, unknown scheme or version refused', () => {
  const record = createBackupCheck(E, ACCOUNT);

  it('covers the meta-address and commitment the words restore', () => {
    const b = deriveBackup(E, ACCOUNT);
    expect(record.metaAddress).toBe(toHex(b.stealth.metaAddress));
    expect(record.recoveryCommitment).toBe(b.recovery.commitment);
    expect(record.version).toBe(1);
    expect(record.schemeId).toBe(3);
    expect(() => verifyBackupCheck(record, E)).not.toThrow();
  });

  it('a spoofed meta-address in the record is refused by the checksum', () => {
    const spoofed = createBackupCheck(OTHER_E, ACCOUNT).metaAddress;
    expect(spoofed).not.toBe(record.metaAddress);
    expect(code(() => verifyBackupCheck({ ...record, metaAddress: spoofed }))).toBe('backup-checksum');
    expect(code(() => verifyBackupCheck({ ...record, metaAddress: spoofed }, E))).toBe('backup-checksum');
  });

  it('a spoofed meta-address with a recomputed checksum is refused by the words', () => {
    const other = createBackupCheck(OTHER_E, ACCOUNT);
    const forged: BackupCheck = { ...record, metaAddress: other.metaAddress };
    forged.checksum = backupCheckChecksum(forged);
    expect(code(() => verifyBackupCheck(forged))).toBeUndefined(); // self-consistent without the words
    expect(code(() => verifyBackupCheck(forged, E))).toBe('key-mismatch');
  });

  it('a swapped recovery commitment, account or index is refused', () => {
    const flip = (h: string) => (h.slice(0, -1) + (h.endsWith('0') ? '1' : '0')) as `0x${string}`;
    expect(code(() => verifyBackupCheck({ ...record, recoveryCommitment: flip(record.recoveryCommitment) }))).toBe('backup-checksum');
    expect(code(() => verifyBackupCheck({ ...record, account: '0x0000000000000000000000000000000000000001' }))).toBe('backup-checksum');
    expect(code(() => verifyBackupCheck({ ...record, keygenIndex: 1 }))).toBe('backup-checksum');
    expect(code(() => verifyBackupCheck(record, OTHER_E))).toBe('key-mismatch');
  });

  it('refuses an unknown version or schemeId before anything else', () => {
    for (const bad of [
      { ...record, version: 2 },
      { ...record, version: 0 },
      { ...record, schemeId: 1 },
      { ...record, schemeId: 4 },
      { ...record, version: '1' as unknown as number },
    ]) {
      expect(code(() => verifyBackupCheck(bad, E))).toBe('unsupported-backup');
      expect(code(() => backupCheckChecksum(bad))).toBe('unsupported-backup');
    }
  });

  it('a meta-address from the registry or a cache must equal the covered one', () => {
    expect(() => assertMetaAddressMatchesBackup(record, record.metaAddress)).not.toThrow();
    const other = createBackupCheck(OTHER_E, ACCOUNT).metaAddress;
    expect(code(() => assertMetaAddressMatchesBackup(record, other))).toBe('backup-checksum');
  });

  it('text form round-trips and refuses unknown prefix, version or schemeId', () => {
    const text = encodeBackupCheckText(record);
    expect(text.startsWith('erc8441-backup-check:1:3:')).toBe(true);
    expect(parseBackupCheckText(text, record.metaAddress)).toEqual(record);
    expect(code(() => parseBackupCheckText(text.replace(':1:3:', ':2:3:'), record.metaAddress))).toBe('unsupported-backup');
    expect(code(() => parseBackupCheckText(text.replace(':1:3:', ':1:1:'), record.metaAddress))).toBe('unsupported-backup');
    expect(code(() => parseBackupCheckText(text.replace('erc8441-backup-check', 'other'), record.metaAddress))).toBe('unsupported-backup');
    const other = createBackupCheck(OTHER_E, ACCOUNT).metaAddress;
    expect(code(() => parseBackupCheckText(text, other))).toBe('backup-checksum');
  });
});
