import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  buildLeanSphincsFrameProof,
  buildMldsa44FrameProof,
  buildPqFrameProof,
  encodeMldsa44VerifierInput,
  encodePqVerifierInput,
  LEANSPHINCS_INPUT_LENGTH,
  LEANSPHINCS_PK_LENGTH,
  LEANSPHINCS_PROOF_LENGTH,
  LEANSPHINCS_SIG_LENGTH,
  LEANSPHINCS_VERIFIER,
  leanSphincsSignedMessage,
  MLDSA44_VERIFIER,
  mldsa44VerifierModel,
  parsePqFrameProof,
  PQ_FRAME_SCHEMES,
  pqClaimKey,
  StealthError,
  type PqFrameScheme,
} from '../src/index.ts';

const msg = keccak_256(new TextEncoder().encode('eip-8141 claim key'));
const { publicKey: mldsaPk, secretKey: mldsaSk } = ml_dsa44.keygen(new Uint8Array(32).fill(9));
// leanSPHINCS: no signer in this package. Length-correct placeholder bytes; the verifier, not the builder, decides validity.
const lsPk = Uint8Array.from({ length: 36 }, (_, i) => i + 1);
const lsSig = Uint8Array.from({ length: 5646 }, (_, i) => (i * 7) & 0xff);
// ML-DSA-44 and the 144-bit leanSPHINCS set are below 160 bits: every generic call names the opt-in.
const OPT = { allowBelow160: true } as const;
const LS144 = { scheme: 'leansphincs', allowBelow160: true } as const;

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof StealthError ? e.code : 'other';
  }
  return undefined;
}

describe('EIP-8141 claim key: one rule for ML-DSA-44 and leanSPHINCS', () => {
  it('leanSPHINCS constants match EIP-8141 after PR 12912', () => {
    expect(LEANSPHINCS_VERIFIER).toMatch(/^0x0{36}81a3$/);
    expect(LEANSPHINCS_PK_LENGTH).toBe(36);
    expect(LEANSPHINCS_SIG_LENGTH).toBe(5646);
    expect(LEANSPHINCS_PROOF_LENGTH).toBe(5682);
    expect(LEANSPHINCS_INPUT_LENGTH).toBe(5746);
    expect(PQ_FRAME_SCHEMES['ml-dsa-44'].verifier).toBe(MLDSA44_VERIFIER);
    expect(PQ_FRAME_SCHEMES.leansphincs.verifier).toBe(LEANSPHINCS_VERIFIER);
  });

  it('claim key is the full 32-byte keccak256(pk) for both schemes', () => {
    expect(pqClaimKey('ml-dsa-44', mldsaPk, OPT)).toEqual(keccak_256(mldsaPk));
    expect(pqClaimKey('leansphincs', lsPk, OPT)).toEqual(keccak_256(lsPk));
    expect(pqClaimKey('leansphincs', lsPk, OPT).length).toBe(32);
  });

  it('the ML-DSA-44 builder and the generic builder give the same bytes', () => {
    const sig = ml_dsa44.sign(msg, mldsaSk);
    expect(buildMldsa44FrameProof(mldsaPk, sig)).toEqual(buildPqFrameProof('ml-dsa-44', mldsaPk, sig, OPT));
    const f = buildPqFrameProof('ml-dsa-44', mldsaPk, sig, OPT);
    const input = encodePqVerifierInput('ml-dsa-44', f.key, msg, f.proof, OPT);
    expect(input).toEqual(encodeMldsa44VerifierInput(f.key, msg, f.proof));
    expect(mldsa44VerifierModel(input)).toBe(true);
  });

  it('leanSPHINCS proof is pk || sig and the input is 5746 bytes', () => {
    const f = buildLeanSphincsFrameProof(lsPk, lsSig, LS144);
    expect(f.key).toEqual(keccak_256(lsPk));
    expect(f.proof.length).toBe(5682);
    expect(parsePqFrameProof('leansphincs', f.proof, OPT)).toEqual({ pk: lsPk, sig: lsSig });
    const input = encodePqVerifierInput('leansphincs', f.key, msg, f.proof, OPT);
    expect(input.length).toBe(5746);
    expect(input.subarray(0, 32)).toEqual(f.key);
    expect(input.subarray(64, 100)).toEqual(lsPk);
  });

  it('a key of one scheme cannot be used as the other (pk length checked first)', () => {
    expect(code(() => pqClaimKey('leansphincs', mldsaPk, OPT))).toBe('invalid-length');
    expect(code(() => pqClaimKey('ml-dsa-44', lsPk, OPT))).toBe('invalid-length');
    expect(code(() => buildPqFrameProof('leansphincs', lsPk, lsSig.slice(1), OPT))).toBe('invalid-length');
    expect(code(() => parsePqFrameProof('leansphincs', new Uint8Array(5683), OPT))).toBe('invalid-length');
  });

  it('refuses a claim key that is not keccak256(pk) of the proof, and an unknown scheme', () => {
    const f = buildLeanSphincsFrameProof(lsPk, lsSig, LS144);
    const bad = f.key.slice();
    bad[31]! ^= 1;
    expect(code(() => encodePqVerifierInput('leansphincs', bad, msg, f.proof, OPT))).toBe('key-mismatch');
    // 20-byte address-style key (left-padded) is not the claim key
    const addrKey = new Uint8Array(32);
    addrKey.set(f.key.subarray(12), 12);
    expect(code(() => encodePqVerifierInput('leansphincs', addrKey, msg, f.proof, OPT))).toBe('key-mismatch');
    expect(code(() => pqClaimKey('slh-dsa' as PqFrameScheme, lsPk))).toBe('invalid-suite');
    expect(code(() => pqClaimKey('__proto__' as PqFrameScheme, lsPk))).toBe('invalid-suite');
  });

  it('leanSPHINCS signs msg || 4 zero bytes', () => {
    const m = leanSphincsSignedMessage(msg, LS144);
    expect(m.length).toBe(36);
    expect(m.subarray(0, 32)).toEqual(msg);
    expect(m.subarray(32)).toEqual(new Uint8Array(4));
    expect(code(() => leanSphincsSignedMessage(new Uint8Array(31), LS144))).toBe('invalid-length');
  });
});
