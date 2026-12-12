import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

import { assertLength, concatBytes } from './bytes.ts';
import { StealthError } from './errors.ts';

/**
 * EXPERIMENTAL. ML-DSA-44 proof frames for the draft EIP "ML-DSA-44 Protocol Verifier"
 * (ethereum/EIPs PR 12902, requires EIP-8141). The EIP is a Draft and has no number yet; the
 * verifier address is a provisional devnet assignment and its gas is TBD. Nothing here is on any
 * network. ERC-8441 stealth spends are still authorized by secp256k1 keys: this module does not
 * make the spend path post-quantum, it only builds and checks the bytes such a frame would carry.
 */

/** Provisional devnet address of `MLDSA44_VERIFIER` in PR 12902 (`address(0x81a4)`). */
export const MLDSA44_VERIFIER: `0x${string}` = '0x00000000000000000000000000000000000081a4';
/** FIPS 204 ML-DSA-44 `pkEncode` length. */
export const MLDSA44_PK_LENGTH = 1312;
/** FIPS 204 ML-DSA-44 `sigEncode` length. */
export const MLDSA44_SIG_LENGTH = 2420;
/** `pk || sig`, the proof of an ML-DSA-44 proof frame. */
export const MLDSA44_PROOF_LENGTH = 3732;
/** Verifier input: `key (32) || msg (32) || proof (3732)`. */
export const MLDSA44_INPUT_LENGTH: number = 64 + MLDSA44_PROOF_LENGTH;

export type Mldsa44FrameProof = PqFrameProof;

/** A post-quantum proof frame: 32-byte claim key and `pk || sig`. */
export type PqFrameProof = {
  /** Claim key: `keccak256(pk)`, the full 32 bytes (not a 20-byte address). */
  key: Uint8Array;
  /** `pk || sig`: 3732 bytes for ML-DSA-44, 5682 for leanSPHINCS. */
  proof: Uint8Array;
};

/**
 * Builds the claim key and proof for an EIP-8141 proof frame targeting `MLDSA44_VERIFIER`.
 * Checks only lengths, as the verifier does: every byte string of the right length decodes, and
 * signature validity (hints, norm of z, c~) is decided by verification, not here.
 */
export function buildMldsa44FrameProof(pk: Uint8Array, sig: Uint8Array): Mldsa44FrameProof {
  // Same claim key rule as leanSPHINCS: see pqClaimKey.
  return buildPqFrameProof('ml-dsa-44', pk, sig);
}

/** `key || msg || proof`, the input the protocol verifier evaluates. `msg` is 32 bytes (zero = canonical sig hash). */
export function encodeMldsa44VerifierInput(key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array {
  assertLength(key, 32, 'claim key');
  assertLength(msg, 32, 'msg');
  assertLength(proof, MLDSA44_PROOF_LENGTH, 'ML-DSA-44 proof');

  return concatBytes(key, msg, proof);
}

/**
 * Splits a proof back into `pk` and `sig`. Throws on any length other than 3732 (the EIP makes a
 * 3731 or 3733 byte proof an invalid transaction).
 */
export function parseMldsa44FrameProof(proof: Uint8Array): { pk: Uint8Array; sig: Uint8Array } {
  assertLength(proof, MLDSA44_PROOF_LENGTH, 'ML-DSA-44 proof');

  return { pk: proof.slice(0, MLDSA44_PK_LENGTH), sig: proof.slice(MLDSA44_PK_LENGTH) };
}

/**
 * Off-chain model of `mldsa44_verifier(input)` from PR 12902: length check, `key == keccak256(pk)`,
 * then pure ML-DSA-44 verify with the empty context over the 32-byte `msg`. Returns false, never
 * throws, on malformed input. Gas (`MLDSA44_VERIFIER_GAS`, TBD) is not modelled. For tests and
 * wallet pre-checks only; the resolution of a zero `msg` to `compute_sig_hash(tx)` is the caller's job.
 */
export function mldsa44VerifierModel(input: Uint8Array): boolean {
  if (!(input instanceof Uint8Array) || input.length !== MLDSA44_INPUT_LENGTH) return false;

  const key = input.subarray(0, 32);
  const msg = input.subarray(32, 64);
  const pk = input.subarray(64, 64 + MLDSA44_PK_LENGTH);
  const sig = input.subarray(64 + MLDSA44_PK_LENGTH);
  const expected = keccak_256(pk);

  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) return false;

  try {
    return ml_dsa44.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/** Signs a 32-byte frame message with pure ML-DSA-44 and the empty context, then builds the proof. */
export function signMldsa44Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): Mldsa44FrameProof {
  assertLength(msg, 32, 'msg');
  if (!(secretKey instanceof Uint8Array)) throw new StealthError('invalid-key', 'secret key must be bytes');

  return buildMldsa44FrameProof(publicKey, ml_dsa44.sign(msg, secretKey));
}

// ------------------------------------------------------------------ leanSPHINCS and one claim key rule

/**
 * Provisional devnet address of `LEANSPHINCS_VERIFIER` in EIP-8141 (`address(0x81a3)`), as merged in
 * ethereum/EIPs PR 12912 (11 Dec 2026), which follows ethereum/lean-sphincs.
 */
export const LEANSPHINCS_VERIFIER: `0x${string}` = '0x00000000000000000000000000000000000081a3';
/** leanSPHINCS public key: 18-byte `PK.seed` || 18-byte `PK.root` (EIP-8141 after PR 12912). */
export const LEANSPHINCS_PK_LENGTH = 36;
/** leanSPHINCS signature length in EIP-8141 after PR 12912. */
export const LEANSPHINCS_SIG_LENGTH = 5646;
/** `pk || signature`, the proof of a leanSPHINCS proof frame. */
export const LEANSPHINCS_PROOF_LENGTH: number = LEANSPHINCS_PK_LENGTH + LEANSPHINCS_SIG_LENGTH;
/** Verifier input: `key (32) || msg (32) || pk (36) || signature (5646)` = 5746 bytes. */
export const LEANSPHINCS_INPUT_LENGTH: number = 64 + LEANSPHINCS_PROOF_LENGTH;

/** Post-quantum protocol verifiers whose claim key is `keccak256(pk)` and whose proof is `pk || sig`. */
export type PqFrameScheme = 'ml-dsa-44' | 'leansphincs';

type PqFrameParams = { verifier: `0x${string}`; pkLength: number; sigLength: number };

/** One table, so both schemes share one claim key rule and one proof layout. */
export const PQ_FRAME_SCHEMES: Readonly<Record<PqFrameScheme, Readonly<PqFrameParams>>> = Object.freeze({
  'ml-dsa-44': Object.freeze({ verifier: MLDSA44_VERIFIER, pkLength: MLDSA44_PK_LENGTH, sigLength: MLDSA44_SIG_LENGTH }),
  leansphincs: Object.freeze({ verifier: LEANSPHINCS_VERIFIER, pkLength: LEANSPHINCS_PK_LENGTH, sigLength: LEANSPHINCS_SIG_LENGTH }),
});

function pqParams(scheme: PqFrameScheme): Readonly<PqFrameParams> {
  const params = Object.prototype.hasOwnProperty.call(PQ_FRAME_SCHEMES, scheme) ? PQ_FRAME_SCHEMES[scheme] : undefined;

  if (!params) throw new StealthError('invalid-suite', `unknown EIP-8141 proof scheme: ${String(scheme)}`);

  return params;
}

/**
 * The claim key of a post-quantum proof frame: the full 32-byte `keccak256(pk)`, never a 20-byte
 * address. ML-DSA-44 (PR 12902) and leanSPHINCS (EIP-8141 after PR 12912) use the same rule, so a
 * wallet stores one 32-byte id per spend key and tests it with `HASCLAIM(verifier, key, msg)`.
 * The public key length is checked first, so a key of one scheme cannot be passed off as the other.
 */
export function pqClaimKey(scheme: PqFrameScheme, pk: Uint8Array): Uint8Array {
  assertLength(pk, pqParams(scheme).pkLength, `${scheme} public key`);

  return keccak_256(pk);
}

/** Claim key and `pk || sig` proof for either scheme. Lengths only; validity is the verifier's job. */
export function buildPqFrameProof(scheme: PqFrameScheme, pk: Uint8Array, sig: Uint8Array): PqFrameProof {
  const { sigLength } = pqParams(scheme);
  const key = pqClaimKey(scheme, pk);

  assertLength(sig, sigLength, `${scheme} signature`);

  return { key, proof: concatBytes(pk, sig) };
}

/** Splits a proof of either scheme into `pk` and `sig`; throws on any other length. */
export function parsePqFrameProof(scheme: PqFrameScheme, proof: Uint8Array): { pk: Uint8Array; sig: Uint8Array } {
  const { pkLength, sigLength } = pqParams(scheme);

  assertLength(proof, pkLength + sigLength, `${scheme} proof`);

  return { pk: proof.slice(0, pkLength), sig: proof.slice(pkLength) };
}

/** `key || msg || proof` for either scheme, with the claim key recomputed from the proof and compared. */
export function encodePqVerifierInput(scheme: PqFrameScheme, key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array {
  assertLength(key, 32, 'claim key');
  assertLength(msg, 32, 'msg');

  const { pk } = parsePqFrameProof(scheme, proof);
  const expected = keccak_256(pk);
  let diff = 0;

  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) throw new StealthError('key-mismatch', 'claim key is not keccak256(pk) of the proof');

  return concatBytes(key, msg, proof);
}

/** leanSPHINCS proof frame builder (EIP-8141 `LEANSPHINCS_VERIFIER`). No signing or verification here. */
export function buildLeanSphincsFrameProof(pk: Uint8Array, sig: Uint8Array): PqFrameProof {
  return buildPqFrameProof('leansphincs', pk, sig);
}

/**
 * The message leanSPHINCS signs inside the verifier: the 32-byte frame `msg` followed by four zero
 * bytes (`leansphincs_verify(pk, msg + b"\x00" * 4, signature)` in EIP-8141 after PR 12912).
 */
export function leanSphincsSignedMessage(msg: Uint8Array): Uint8Array {
  assertLength(msg, 32, 'msg');

  return concatBytes(msg, new Uint8Array(4));
}
