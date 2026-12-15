import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  assertVerifierPinned,
  buildLeanSphincsFrameProof,
  buildMldsa44FrameProof,
  buildPqFrameProof,
  DEFAULT_PQ_FRAME_SCHEME,
  encodePqVerifierInput,
  LEANSPHINCS160_CONTEXT,
  LEANSPHINCS160_MSG_LENGTH,
  LEANSPHINCS160_PK_LENGTH,
  LEANSPHINCS160_SIG_LENGTH,
  leanSphincsSignedMessage,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  mldsa65VerifierModel,
  parsePqFrameProof,
  PQ_FRAME_SCHEMES,
  PQ_PARAM_SET_IDS,
  pqClaimKey,
  signMldsa44Frame,
  signMldsa65Frame,
  StealthError,
  type PqFrameScheme,
} from '../src/index.ts';

const msg = keccak_256(new TextEncoder().encode('160-bit frame'));
const ls160Pk = Uint8Array.from({ length: 40 }, (_, i) => i + 1);
const ls160Sig = Uint8Array.from({ length: 6772 }, (_, i) => (i * 11) & 0xff);
const ls144Pk = Uint8Array.from({ length: 36 }, (_, i) => i + 1);
const ls144Sig = Uint8Array.from({ length: 5646 }, (_, i) => (i * 7) & 0xff);

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof StealthError ? e.code : 'other';
  }
  return undefined;
}

describe('160-bit defaults for EIP-8141 proof frames (Magicians 30775)', () => {
  it('leanSPHINCS 160-bit sizes match ethereum/lean-sphincs b8baf1b (N = 20, FORS 17x10, layers 5, 5, 20, WOTS+C v = 40)', () => {
    const N = 20;
    const K = 17;
    const A = 10;
    const V = 40;
    const layers = [5, 5, 20];
    expect(LEANSPHINCS160_PK_LENGTH).toBe(2 * N);
    expect(LEANSPHINCS160_SIG_LENGTH).toBe(N + K * (A + 1) * N + layers.reduce((s, h) => s + 4 + V * N + h * N, 0));
    expect(LEANSPHINCS160_SIG_LENGTH).toBe(6772);
    expect(LEANSPHINCS160_MSG_LENGTH).toBe(40);
    expect(LEANSPHINCS160_CONTEXT).toBe('leanSPHINCS:160-v1');
  });

  it('default scheme is the 160-bit leanSPHINCS set, and every set in the table says whether it meets 160', () => {
    expect(DEFAULT_PQ_FRAME_SCHEME).toBe('leansphincs-160');
    for (const [scheme, p] of Object.entries(PQ_FRAME_SCHEMES)) {
      expect(p.meets160, scheme).toBe(p.securityBits >= 159);
      if (p.meets160) expect(p.verifier, scheme + ' has no EIP verifier address yet').toBeNull();
    }
    expect(PQ_FRAME_SCHEMES['ml-dsa-65']).toMatchObject({ pkLength: 1952, sigLength: 3309, meets160: true });
    expect(PQ_FRAME_SCHEMES['ml-dsa-44'].meets160).toBe(false);
    expect(PQ_FRAME_SCHEMES.leansphincs.meets160).toBe(false);
  });

  it('buildLeanSphincsFrameProof defaults to the 160-bit set (40 + 6772 byte proof, 6876 byte verifier input)', () => {
    const f = buildLeanSphincsFrameProof(ls160Pk, ls160Sig);
    expect(f.key).toEqual(keccak_256(ls160Pk));
    expect(f.proof.length).toBe(40 + 6772);
    expect(parsePqFrameProof('leansphincs-160', f.proof)).toEqual({ pk: ls160Pk, sig: ls160Sig });
    expect(encodePqVerifierInput('leansphincs-160', f.key, msg, f.proof).length).toBe(64 + 40 + 6772);
    expect(code(() => buildLeanSphincsFrameProof(ls144Pk, ls144Sig))).toBe('invalid-length');
  });

  it('the 144-bit set and ML-DSA-44 need the explicit opt-in', () => {
    expect(code(() => buildLeanSphincsFrameProof(ls144Pk, ls144Sig, { scheme: 'leansphincs' }))).toBe('invalid-suite');
    expect(code(() => pqClaimKey('leansphincs', ls144Pk))).toBe('invalid-suite');
    expect(code(() => buildPqFrameProof('ml-dsa-44', new Uint8Array(1312), new Uint8Array(2420)))).toBe('invalid-suite');
    expect(code(() => leanSphincsSignedMessage(msg, { scheme: 'leansphincs' }))).toBe('invalid-suite');
    expect(buildLeanSphincsFrameProof(ls144Pk, ls144Sig, { scheme: 'leansphincs', allowBelow160: true }).proof.length).toBe(5682);
    expect(pqClaimKey('leansphincs', ls144Pk, { allowBelow160: true })).toEqual(keccak_256(ls144Pk));
    // The ML-DSA-44 named helpers are themselves the explicit choice.
    const { publicKey, secretKey } = ml_dsa44.keygen(new Uint8Array(32).fill(2));
    const f = signMldsa44Frame(secretKey, publicKey, msg);
    expect(buildMldsa44FrameProof(publicKey, f.proof.subarray(1312))).toEqual(f);
  });

  it('a 160-bit key cannot be passed as a 144-bit one or the reverse', () => {
    expect(code(() => pqClaimKey('leansphincs-160', ls144Pk))).toBe('invalid-length');
    expect(code(() => pqClaimKey('leansphincs', ls160Pk, { allowBelow160: true }))).toBe('invalid-length');
    expect(code(() => buildLeanSphincsFrameProof(ls160Pk, ls160Sig.slice(1)))).toBe('invalid-length');
    expect(code(() => buildLeanSphincsFrameProof(ls160Pk, ls160Sig, { scheme: 'ml-dsa-65' as never }))).toBe('invalid-suite');
    expect(code(() => pqClaimKey('leansphincs-128' as PqFrameScheme, ls160Pk))).toBe('invalid-suite');
  });

  it('signed message: 160-bit set pads msg to 40 bytes (provisional), 144-bit set to 36', () => {
    const m160 = leanSphincsSignedMessage(msg);
    expect(m160.length).toBe(40);
    expect(m160.subarray(0, 32)).toEqual(msg);
    expect(m160.subarray(32)).toEqual(new Uint8Array(8));
    expect(leanSphincsSignedMessage(msg, { scheme: 'leansphincs', allowBelow160: true }).length).toBe(36);
  });

  it('ML-DSA-65 frame: sign, encode and verify with the PR 12902 layout; tampering fails', () => {
    const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(6));
    expect(publicKey.length).toBe(MLDSA65_PK_LENGTH);
    const f = signMldsa65Frame(secretKey, publicKey, msg);
    expect(f.proof.length).toBe(MLDSA65_PK_LENGTH + MLDSA65_SIG_LENGTH);
    const input = encodePqVerifierInput('ml-dsa-65', f.key, msg, f.proof);
    expect(mldsa65VerifierModel(input)).toBe(true);
    const flipped = input.slice();
    flipped[flipped.length - 1]! ^= 1;
    expect(mldsa65VerifierModel(flipped)).toBe(false);
    const wrongKey = input.slice();
    wrongKey[0]! ^= 1;
    expect(mldsa65VerifierModel(wrongKey)).toBe(false);
    expect(mldsa65VerifierModel(input.subarray(1))).toBe(false);
  });

  it('parameter set ids include the new sets, and a 160-bit set has no default verifier address to pin', async () => {
    expect(PQ_PARAM_SET_IDS['leansphincs-160']).toBe('leansphincs-160/pk40/sig6772');
    expect(PQ_PARAM_SET_IDS['ml-dsa-65']).toBe('ml-dsa-65/pk1952/sig3309');
    const io = { getCode: async () => '0x6000' };
    await expect(assertVerifierPinned({ scheme: 'leansphincs-160', paramSet: PQ_PARAM_SET_IDS['leansphincs-160'] }, io)).rejects.toThrow(/20-byte address/);
  });
});
