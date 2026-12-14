import { describe, expect, it } from 'vitest';

import { publicKeyOf } from '../src/curve.ts';
import {
  CLASSICAL_SCHEME_ID,
  createScannerSet,
  deriveKeys,
  bindScanner,
  decodeMetaAddress,
  defineSuite,
  generateStealthAddress,
  ML_KEM_768,
  ML_KEM_1024,
  SCHEME_3,
  scanWithCursors,
  selectSuite,
  StealthError,
  type AnnouncementFields,
  type HybridSuite,
  type Scanner,
} from '../src/index.ts';

/**
 * No-downgrade suite selection and per-scheme scan cursors, after z0r0z/tacit PR 263: a sender
 * refuses to drop to classical schemeId 1 when the recipient's hybrid entry is unusable, and one
 * scheme's failed read never moves (or blocks) another scheme's scan progress.
 */

const scalar = (b: number) => new Uint8Array(32).fill(b);
const CLASSICAL = new Uint8Array([...publicKeyOf(scalar(5)), ...publicKeyOf(scalar(6))]);
const keys3 = deriveKeys(new Uint8Array(32).fill(0x31), 0, SCHEME_3);
const MALFORMED_3 = new Uint8Array(SCHEME_3.metaAddressLength);

const entries = (pairs: [number, Uint8Array | null][]) => new Map(pairs);

function refused(fn: () => unknown): StealthError {
  try {
    fn();
  } catch (error) {
    if (error instanceof StealthError) {
      return error;
    }
    throw error;
  }
  throw new Error('expected a throw');
}

describe('selectSuite never downgrades to classical schemeId 1 silently', () => {
  it('valid scheme 3 and scheme 1 entries: scheme 3 is chosen, with or without the opt-in', () => {
    const e = entries([[3, keys3.metaAddress], [CLASSICAL_SCHEME_ID, CLASSICAL]]);

    expect(selectSuite(e)?.suite).toBe(SCHEME_3);
    expect(selectSuite(e, [SCHEME_3], { allowClassicalFallback: true })?.suite).toBe(SCHEME_3);
  });

  it('malformed scheme 3 and valid scheme 1: throws downgrade-refused by default', () => {
    const e = entries([[3, MALFORMED_3], [CLASSICAL_SCHEME_ID, CLASSICAL]]);

    expect(refused(() => selectSuite(e)).code).toBe('downgrade-refused');
    expect(refused(() => selectSuite(e, [SCHEME_3], { allowClassicalFallback: false })).code).toBe('downgrade-refused');
  });

  it('malformed scheme 3 and valid scheme 1: picks scheme 1 only with allowClassicalFallback', () => {
    const e = entries([[3, MALFORMED_3], [CLASSICAL_SCHEME_ID, CLASSICAL]]);
    const choice = selectSuite(e, [SCHEME_3], { allowClassicalFallback: true });

    expect(choice).toEqual({ suite: null, schemeId: 1, metaAddress: CLASSICAL });
  });

  it('a wrong-length scheme 3 entry also refuses (size check before decode)', () => {
    const e = entries([[3, keys3.metaAddress.slice(0, 100)], [CLASSICAL_SCHEME_ID, CLASSICAL]]);

    expect(refused(() => selectSuite(e)).code).toBe('downgrade-refused');
  });

  it('no hybrid entry, only scheme 1: null unless the caller opts in', () => {
    const e = entries([[3, null], [CLASSICAL_SCHEME_ID, CLASSICAL]]);

    expect(selectSuite(e)).toBeNull();
    expect(selectSuite(entries([[CLASSICAL_SCHEME_ID, CLASSICAL]]))).toBeNull();
    expect(selectSuite(e, undefined, { allowClassicalFallback: true })?.schemeId).toBe(1);
  });

  it('a malformed scheme 1 entry is never chosen and never turns into a throw', () => {
    const bad = new Uint8Array(66);

    expect(() => selectSuite(entries([[3, MALFORMED_3], [1, bad]]))).toThrow(/does not decode/);
    expect(selectSuite(entries([[1, bad]]), undefined, { allowClassicalFallback: true })).toBeNull();
    expect(selectSuite(entries([[1, CLASSICAL.slice(0, 65)]]), undefined, { allowClassicalFallback: true })).toBeNull();
  });

  it('malformed hybrid entry and no scheme 1: a broken entry is reported, not "no stealth address"', () => {
    // external review point 3: a non-empty entry that fails decoding still counts as registered
    expect(() => selectSuite(entries([[3, MALFORMED_3]]))).toThrowError(expect.objectContaining({ code: 'invalid-meta-address' }));
    expect(selectSuite(entries([[3, new Uint8Array(0)]]))).toBeNull();
    expect(selectSuite(entries([[3, null]]))).toBeNull();
  });

  it('the returned meta-address is a copy', () => {
    const source = CLASSICAL.slice();
    const choice = selectSuite(entries([[1, source]]), [SCHEME_3], { allowClassicalFallback: true })!;

    source[0] = 0;
    expect(choice.metaAddress[0]).toBe(CLASSICAL[0]);
  });
});

/** Test-only second suite so the set holds two schemes. */
const OTHER: HybridSuite = defineSuite({
  schemeId: 0xfff5,
  name: 'cursor test suite (ML-KEM-1024)',
  kem: ML_KEM_1024,
  combinerDomain: 'pq-stealth/hybrid-payment/v1/ML-KEM-1024/cursor-test',
});
const keysOther = deriveKeys(new Uint8Array(32).fill(0x32), 0, OTHER);

function announcement(metaAddress: Uint8Array, suite: HybridSuite): AnnouncementFields {
  const p = generateStealthAddress(metaAddress, undefined, suite);

  return { schemeId: suite.schemeId, stealthAddress: p.stealthAddress, ephemeralPubKey: p.ephemeralPubKey, metadata: new Uint8Array([p.viewTag]) };
}

describe('scanWithCursors: one cursor per schemeId', () => {
  const s3 = bindScanner(keys3.trackingKey, decodeMetaAddress(keys3.metaAddress));
  const sOther = bindScanner(keysOther.trackingKey, decodeMetaAddress(keysOther.metaAddress, OTHER), OTHER);
  const pay3 = announcement(keys3.metaAddress, SCHEME_3);
  const payOther = announcement(keysOther.metaAddress, OTHER);

  it('both schemes healthy: both advance to toBlock + 1 and both payments are found', async () => {
    const res = await scanWithCursors(createScannerSet([s3, sOther]), new Map([[3, 100n], [OTHER.schemeId, 50n]]), (id) => ({
      toBlock: 200n,
      announcements: id === 3 ? [pay3] : [payOther],
    }));

    expect([...res.cursors]).toEqual([[3, 201n], [OTHER.schemeId, 201n]]);
    expect(res.matches.map((m) => m.schemeId)).toEqual([3, OTHER.schemeId]);
    expect(res.errors.size).toBe(0);
  });

  it('a throwing scanner for one scheme: its cursor stays, the other scheme advances', async () => {
    const throwingKem = { ...ML_KEM_768, decapsulate: (): Uint8Array => { throw new Error('kem backend down'); } };
    const broken: Scanner = { ...s3, suite: { ...SCHEME_3, kem: throwingKem } };
    const reads: [number, bigint][] = [];
    const res = await scanWithCursors(createScannerSet([broken, sOther]), new Map([[3, 100n], [OTHER.schemeId, 50n]]), (id, from) => {
      reads.push([id, from]);
      return { toBlock: 200n, announcements: id === 3 ? [pay3] : [payOther] };
    });

    expect(reads).toEqual([[3, 100n], [OTHER.schemeId, 50n]]);
    expect(res.cursors.get(3)).toBe(100n);
    expect(res.cursors.get(OTHER.schemeId)).toBe(201n);
    expect((res.errors.get(3) as Error).message).toBe('kem backend down');
    expect(res.matches.map((m) => m.schemeId)).toEqual([OTHER.schemeId]);
  });

  it('a rejected read for one scheme: same isolation, and the retry resumes from the old cursor', async () => {
    let fail = true;
    const read = async (id: number) => {
      if (id === OTHER.schemeId && fail) {
        throw new Error('rpc timeout');
      }
      return { toBlock: 300n, announcements: id === 3 ? [pay3] : [payOther] };
    };
    const set = createScannerSet([s3, sOther]);
    const first = await scanWithCursors(set, new Map([[3, 10n], [OTHER.schemeId, 20n]]), read);

    expect(first.cursors.get(3)).toBe(301n);
    expect(first.cursors.get(OTHER.schemeId)).toBe(20n);

    fail = false;
    const second = await scanWithCursors(set, first.cursors, async (id, from) => {
      expect(from).toBe(id === 3 ? 301n : 20n);
      return read(id);
    });

    expect(second.cursors.get(OTHER.schemeId)).toBe(301n);
    expect(second.matches.map((m) => m.schemeId)).toContain(OTHER.schemeId);
  });

  it('a scheme without a cursor starts at startBlock, and stays uncursored if it fails', async () => {
    const res = await scanWithCursors(createScannerSet([s3, sOther]), new Map(), (id, from) => {
      expect(from).toBe(7n);
      if (id === 3) {
        throw new Error('down');
      }
      return { toBlock: 9n, announcements: [] };
    }, 7n);

    expect(res.cursors.has(3)).toBe(false);
    expect(res.cursors.get(OTHER.schemeId)).toBe(10n);
  });

  it('a reader that goes backwards is an error for that scheme only', async () => {
    const res = await scanWithCursors(createScannerSet([s3, sOther]), new Map([[3, 100n], [OTHER.schemeId, 100n]]), (id) => ({
      toBlock: id === 3 ? 50n : 150n,
      announcements: [],
    }));

    expect(res.cursors.get(3)).toBe(100n);
    expect(res.cursors.get(OTHER.schemeId)).toBe(151n);
    expect(res.errors.has(3)).toBe(true);
  });

  it('does not mutate the caller cursor map', async () => {
    const cursors = new Map([[3, 1n]]);

    await scanWithCursors(createScannerSet([s3]), cursors, () => ({ toBlock: 5n, announcements: [] }));
    expect(cursors.get(3)).toBe(1n);
  });
});
