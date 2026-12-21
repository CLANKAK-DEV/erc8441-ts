import { describe, expect, it } from 'vitest';

import {
  DEFAULT_ACCOUNT,
  KEY_SLOT,
  SET_DELEGATE_DATA_LENGTH,
  SET_DELEGATE_SELECTOR,
  SET_KEY_MAX_DATA_LENGTH,
  SET_KEY_MIN_DATA_LENGTH,
  SET_KEY_SELECTOR,
  TX_MAX_GAS_LIMIT,
  TX_MAX_TOTAL_GAS_LIMIT,
  VOUCH_DATA_LENGTH,
  VOUCH_SELECTOR,
  encodeSetDelegateData,
  encodeSetKeyData,
  packAccountKeySlots,
  unpackAccountKeySlots,
  validateFrameTxGasLimits,
} from '../src/eip8141.ts';

function fillBytes(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = (seed + i) & 0xff;
  if (out.every((b) => b === 0)) out[0] = 1;
  return out;
}

describe('EIP-8141 PR 12975 default keyed account & selectors', () => {
  const verifier = fillBytes(20, 0x11);
  const delegate = fillBytes(20, 0x22);

  it('matches PR 12975 constants', () => {
    expect(DEFAULT_ACCOUNT).toBe('0x0000000000000000000000000000000000008141');
    expect(KEY_SLOT).toBe('0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500');
    expect(SET_DELEGATE_SELECTOR).toBe(0x00);
    expect(SET_DELEGATE_DATA_LENGTH).toBe(21);
    expect(SET_KEY_SELECTOR).toBe(0x01);
    expect(SET_KEY_MIN_DATA_LENGTH).toBe(53);
    expect(SET_KEY_MAX_DATA_LENGTH).toBe(85);
    expect(VOUCH_SELECTOR).toBe(0x02);
    expect(VOUCH_DATA_LENGTH).toBe(65);
  });

  it('packs 32B and 43B keys into exactly 2 x 32-byte slots and round-trips', () => {
    for (const k of [32, 43]) {
      const key = fillBytes(k, 0x30);
      const slots = packAccountKeySlots(verifier, key);
      expect(slots).toHaveLength(2);
      expect(slots[0]).toHaveLength(32);
      expect(slots[1]).toHaveLength(32);
      expect(slots[0]![20]).toBe(k);
      const unpacked = unpackAccountKeySlots(slots);
      expect(unpacked.verifier).toEqual(verifier);
      expect(unpacked.key).toEqual(key);
    }
  });

  it('packs 44B and 64B keys into exactly 3 x 32-byte slots and round-trips', () => {
    for (const k of [44, 64]) {
      const key = fillBytes(k, 0x50);
      const slots = packAccountKeySlots(verifier, key);
      expect(slots).toHaveLength(3);
      expect(slots[0]).toHaveLength(32);
      expect(slots[1]).toHaveLength(32);
      expect(slots[2]).toHaveLength(32);
      expect(slots[0]![20]).toBe(k);
      const unpacked = unpackAccountKeySlots(slots);
      expect(unpacked.verifier).toEqual(verifier);
      expect(unpacked.key).toEqual(key);
    }
  });

  it('rejects key lengths < 32 or > 64 on pack and unpack', () => {
    expect(() => packAccountKeySlots(verifier, fillBytes(31, 1))).toThrow(/32 to 64/);
    expect(() => packAccountKeySlots(verifier, fillBytes(65, 1))).toThrow(/32 to 64/);

    const badLow = [new Uint8Array(32), new Uint8Array(32)];
    badLow[0]![20] = 31;
    expect(() => unpackAccountKeySlots(badLow)).toThrow(/32 to 64/);

    const badHigh = [new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)];
    badHigh[0]![20] = 65;
    expect(() => unpackAccountKeySlots(badHigh)).toThrow(/32 to 64/);

    // 44B key with only 2 slots supplied must fail
    const truncated = packAccountKeySlots(verifier, fillBytes(44, 7)).slice(0, 2);
    expect(() => unpackAccountKeySlots(truncated)).toThrow(/requires 3 storage slots/);
  });

  it('encodes 21-byte SET_DELEGATE data and rejects zero / DEFAULT_ACCOUNT', () => {
    const encoded = encodeSetDelegateData(delegate);
    expect(encoded).toHaveLength(21);
    expect(encoded[0]).toBe(0x00);
    expect(encoded.slice(1)).toEqual(delegate);

    expect(() => encodeSetDelegateData(new Uint8Array(20))).toThrow(/zero address/);
    const defaultBytes = new Uint8Array(20);
    defaultBytes[18] = 0x81;
    defaultBytes[19] = 0x41;
    expect(() => encodeSetDelegateData(defaultBytes)).toThrow(/DEFAULT_ACCOUNT/);
    expect(() => encodeSetDelegateData(new Uint8Array(19))).toThrow();
  });

  it('encodes 53..85-byte SET_KEY data and rejects lengths outside 32..64', () => {
    for (const k of [32, 43, 44, 64]) {
      const key = fillBytes(k, 0x70);
      const encoded = encodeSetKeyData(verifier, key);
      expect(encoded).toHaveLength(21 + k);
      expect(encoded[0]).toBe(0x01);
      expect(encoded.slice(1, 21)).toEqual(verifier);
      expect(encoded.slice(21)).toEqual(key);
    }
    expect(() => encodeSetKeyData(verifier, fillBytes(31, 1))).toThrow(/32 to 64/);
    expect(() => encodeSetKeyData(verifier, fillBytes(65, 1))).toThrow(/32 to 64/);
    expect(() => encodeSetKeyData(verifier, new Uint8Array(32))).toThrow(/all zero/);
  });
});

describe('EIP-8141 PR 12999 two-tier gas limits', () => {
  it('accepts exact EIP-7825 (16,777,216) and EIP-8037 (4,294,967,295) boundaries', () => {
    const atExecCap = validateFrameTxGasLimits({
      intrinsicGas: 15_000n,
      calldataFloorGas: 16_777_216n,
      frames: [{ execution: 16_762_216n, state: 600_000n }],
    });
    expect(atExecCap.maxExecutionGas).toBe(TX_MAX_GAS_LIMIT);
    expect(atExecCap.maxGas).toBe(17_377_216n);

    const atTotalCap = validateFrameTxGasLimits({
      intrinsicGas: 15_000n,
      calldataFloorGas: 0n,
      frames: [
        { execution: 100_000n, state: TX_MAX_TOTAL_GAS_LIMIT - 115_000n },
      ],
    });
    expect(atTotalCap.maxExecutionGas).toBe(115_000n);
    expect(atTotalCap.maxGas).toBe(TX_MAX_TOTAL_GAS_LIMIT);
  });

  it('rejects max(intrinsic + exec, floor) > 16,777,216', () => {
    expect(() =>
      validateFrameTxGasLimits({
        intrinsicGas: 15_000n,
        calldataFloorGas: 0n,
        frames: [{ execution: TX_MAX_GAS_LIMIT - 14_999n, state: 0n }],
      }),
    ).toThrow(/TX_MAX_GAS_LIMIT/);

    expect(() =>
      validateFrameTxGasLimits({
        intrinsicGas: 15_000n,
        calldataFloorGas: TX_MAX_GAS_LIMIT + 1n,
        frames: [{ execution: 100_000n, state: 0n }],
      }),
    ).toThrow(/TX_MAX_GAS_LIMIT/);
  });

  it('rejects max_execution_gas + total_frame_state_gas > 4,294,967,295', () => {
    expect(() =>
      validateFrameTxGasLimits({
        intrinsicGas: 15_000n,
        calldataFloorGas: 0n,
        frames: [
          { execution: 100_000n, state: TX_MAX_TOTAL_GAS_LIMIT - 114_999n },
        ],
      }),
    ).toThrow(/TX_MAX_TOTAL_GAS_LIMIT/);
  });

  it('rejects negative gas values', () => {
    expect(() =>
      validateFrameTxGasLimits({
        intrinsicGas: -1n,
        calldataFloorGas: 0n,
        frames: [],
      }),
    ).toThrow(/non-negative/);
  });
});
