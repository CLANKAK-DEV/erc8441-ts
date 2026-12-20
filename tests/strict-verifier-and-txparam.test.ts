import { describe, expect, it } from 'vitest';
import {
  ERC1271_MAGIC_VALUE,
  ERC7913_MAGIC_VALUE,
  StealthError,
  checkRpcVsBlockInclusion,
  createStrictVerifierAdapter,
  detectTxParamSelectorMismatch,
  evaluateTxParamSelector,
} from '../src/index.ts';

describe('strict verifier adapter (7702 / 7851 / 8141)', () => {
  it('forces revert/throw when boolean verifier returns false, zero word, or empty', () => {
    const ok = createStrictVerifierAdapter(() => ({ reverted: false, returnData: true }), 'boolean');
    expect(ok(new Uint8Array())).toEqual({ valid: true, mode: 'boolean', matchedReturn: true });

    const okWord = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: `0x${'00'.repeat(31)}01` }),
      'boolean',
    );
    expect(okWord(new Uint8Array()).valid).toBe(true);

    const returnsFalse = createStrictVerifierAdapter(() => ({ reverted: false, returnData: false }), 'boolean');
    expect(() => returnsFalse(new Uint8Array())).toThrow(StealthError);

    const returnsZeroWord = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: `0x${'00'.repeat(32)}` }),
      'boolean',
    );
    expect(() => returnsZeroWord(new Uint8Array())).toThrow(StealthError);

    const returnsEmpty = createStrictVerifierAdapter(() => ({ reverted: false, returnData: '0x' }), 'boolean');
    expect(() => returnsEmpty(new Uint8Array())).toThrow(StealthError);
  });

  it('forces revert/throw when ERC-1271 or ERC-7913 verifier returns wrong bytes4, 0xffffffff, or swapped magic', () => {
    const valid1271 = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: ERC1271_MAGIC_VALUE }),
      'erc1271',
    );
    expect(valid1271('0x').matchedReturn).toBe(ERC1271_MAGIC_VALUE);

    const valid1271Word = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: `${ERC1271_MAGIC_VALUE}${'00'.repeat(28)}` as `0x${string}` }),
      'erc1271',
    );
    expect(valid1271Word('0x').valid).toBe(true);

    const wrongMagic1271 = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: '0xffffffff' }),
      'erc1271',
    );
    expect(() => wrongMagic1271('0x')).toThrow(/wrong bytes4 magic/);

    const swappedMagic = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: ERC7913_MAGIC_VALUE }),
      'erc1271',
    );
    expect(() => swappedMagic('0x')).toThrow(/wrong bytes4 magic/);

    const zeroMagic7913 = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: '0x00000000' }),
      'erc7913',
    );
    expect(() => zeroMagic7913('0x')).toThrow(/wrong bytes4 magic/);

    const valid7913 = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: ERC7913_MAGIC_VALUE }),
      'erc7913',
    );
    expect(valid7913('0x').matchedReturn).toBe(ERC7913_MAGIC_VALUE);

    const empty7913 = createStrictVerifierAdapter(() => ({ reverted: false, returnData: '0x' }), 'erc7913');
    expect(() => empty7913('0x')).toThrow(/empty return data/);
  });

  it('rejects non-empty return data or boolean false in revert-only PROOF frame mode and propagates reverts', () => {
    const validProof = createStrictVerifierAdapter(() => ({ reverted: false, returnData: '0x' }), 'revert-only');
    expect(validProof('0x').matchedReturn).toBe('empty');

    const leakingBool = createStrictVerifierAdapter(() => ({ reverted: false, returnData: false }), 'revert-only');
    expect(() => leakingBool('0x')).toThrow(/boolean false/);

    const leakingMagic = createStrictVerifierAdapter(
      () => ({ reverted: false, returnData: ERC7913_MAGIC_VALUE }),
      'revert-only',
    );
    expect(() => leakingMagic('0x')).toThrow(/non-empty return data/);

    const reverted = createStrictVerifierAdapter(
      () => ({ reverted: true, reason: 'InvalidSignature()' }),
      'revert-only',
    );
    expect(() => reverted('0x')).toThrow(/InvalidSignature/);
  });
});

describe('RPC acceptance vs block inclusion mismatch harness', () => {
  it('flags mismatch when load-balanced RPC returns txHash but local client rejects and block omits tx', async () => {
    const fakeHash = `0x${'11'.repeat(32)}` as `0x${string}`;
    const result = await checkRpcVsBlockInclusion({
      rawTx: '0x02f800',
      sendViaRpc: async () => ({ accepted: true, txHash: fakeHash }),
      validateLocally: async () => ({
        accepted: false,
        reason: 'EIP-7851 0xef0101 sender cannot originate ECDSA tx',
      }),
      checkBlockInclusion: async () => ({
        included: false,
        reason: 'tx evicted before block inclusion',
      }),
    });

    expect(result.acceptedByRpc).toBe(true);
    expect(result.acceptedByLocalClient).toBe(false);
    expect(result.includedInBlock).toBe(false);
    expect(result.mismatch).toBe(true);
    expect(result.reason).toContain('0xef0101');
  });

  it('reports no mismatch when RPC, local client, and block inclusion agree', async () => {
    const okHash = `0x${'22'.repeat(32)}` as `0x${string}`;
    const result = await checkRpcVsBlockInclusion({
      rawTx: '0x06f800',
      sendViaRpc: async () => ({ accepted: true, txHash: okHash }),
      validateLocally: async () => ({ accepted: true }),
      checkBlockInclusion: async () => ({ included: true }),
    });

    expect(result.mismatch).toBe(false);
    expect(result.includedInBlock).toBe(true);
  });
});

describe('EIP-8141 TXPARAM 0x08 and 0x10 negative tests (master vs execution-specs PR #4209)', () => {
  it('halts on TXPARAM(0x08) and TXPARAM(0x10) under EIP-8141 master', () => {
    const r08 = evaluateTxParamSelector(0x08, 'eip8141-master');
    expect(r08.defined).toBe(false);
    expect(r08.halted).toBe(true);

    const r10 = evaluateTxParamSelector(0x10, 'eip8141-master');
    expect(r10.defined).toBe(false);
    expect(r10.halted).toBe(true);
  });

  it('detects spec divergence between EIP-8141 master and execution-specs PR #4209 on 0x08 and 0x10', () => {
    const m08 = detectTxParamSelectorMismatch(0x08);
    expect(m08.diverges).toBe(true);
    expect(m08.master.halted).toBe(true);
    expect(m08.execSpecsPr4209.defined).toBe(true);

    const m10 = detectTxParamSelectorMismatch(0x10);
    expect(m10.diverges).toBe(true);
    expect(m10.master.halted).toBe(true);
    expect(m10.execSpecsPr4209.defined).toBe(true);

    // Defined master selectors (e.g. 0x00 tx_type, 0x0b payer) agree across both profiles
    expect(detectTxParamSelectorMismatch(0x00).diverges).toBe(false);
    expect(detectTxParamSelectorMismatch(0x0b).diverges).toBe(false);

    // Out-of-range and unassigned selectors halt on both profiles
    expect(evaluateTxParamSelector(0xff, 'eip8141-master').halted).toBe(true);
    expect(evaluateTxParamSelector(0xff, 'exec-specs-pr4209').halted).toBe(true);
    expect(detectTxParamSelectorMismatch(0xff).diverges).toBe(false);
  });
});
