import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { Keccak, keccak_256 } from '@noble/hashes/sha3.js';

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
  // Same claim key rule as leanSPHINCS: see pqClaimKey. Naming ML-DSA-44 is the explicit below-160 opt-in.
  return buildPqFrameProof('ml-dsa-44', pk, sig, { allowBelow160: true });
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

// ------------------------------------------------------------------ 160-bit parameter sets (Magicians 30775)

/**
 * leanSPHINCS 160-bit set (ethereum/lean-sphincs b8baf1b, "Move leanSPHINCS to 20-byte hashes with FORS
 * 17x10", context `leanSPHINCS:160-v1`): 20-byte `PK.seed` || 20-byte `PK.root`. lean-sphincs is under audit.
 */
export const LEANSPHINCS160_PK_LENGTH = 40;
/** leanSPHINCS 160-bit signature: 20 + 17 * 11 * 20 + (904 + 904 + 1204) = 6772 bytes. */
export const LEANSPHINCS160_SIG_LENGTH = 6772;
/** leanSPHINCS 160-bit message length (`MSG_LEN` in lean-sphincs evm/sphincs.py). */
export const LEANSPHINCS160_MSG_LENGTH = 40;
/** Parameter set label of the 160-bit set, as lean-sphincs frames it. */
export const LEANSPHINCS160_CONTEXT = 'leanSPHINCS:160-v1';
/** ML-DSA-65 (FIPS 204, NIST category 3): the smallest ML-DSA set at 160 bits. */
export const MLDSA65_PK_LENGTH = 1952;
export const MLDSA65_SIG_LENGTH = 3309;

/**
 * Post-quantum protocol verifiers whose claim key is `keccak256(pk)` and whose proof is `pk || sig`.
 * `leansphincs` is the set EIP-8141 specifies today (144-bit, 0x81a3), `leansphincs-160` the 160-bit set.
 */
export type PqFrameScheme = 'leansphincs-160' | 'ml-dsa-65' | 'ml-dsa-44' | 'leansphincs';

type PqFrameParams = {
  /** Verifier address, or null while no EIP assigns one (the 160-bit sets today). */
  verifier: `0x${string}` | null;
  pkLength: number;
  sigLength: number;
  /** Classical security level of the parameter set, in bits. */
  securityBits: number;
  /** Whether the set reaches the 160-bit target of Magicians 30775. */
  meets160: boolean;
};

/** One table, so every scheme shares one claim key rule and one proof layout. */
export const PQ_FRAME_SCHEMES: Readonly<Record<PqFrameScheme, Readonly<PqFrameParams>>> = Object.freeze({
  'leansphincs-160': Object.freeze({ verifier: null, pkLength: LEANSPHINCS160_PK_LENGTH, sigLength: LEANSPHINCS160_SIG_LENGTH, securityBits: 159, meets160: true }),
  'ml-dsa-65': Object.freeze({ verifier: null, pkLength: MLDSA65_PK_LENGTH, sigLength: MLDSA65_SIG_LENGTH, securityBits: 182, meets160: true }),
  'ml-dsa-44': Object.freeze({ verifier: MLDSA44_VERIFIER, pkLength: MLDSA44_PK_LENGTH, sigLength: MLDSA44_SIG_LENGTH, securityBits: 123, meets160: false }),
  leansphincs: Object.freeze({ verifier: LEANSPHINCS_VERIFIER, pkLength: LEANSPHINCS_PK_LENGTH, sigLength: LEANSPHINCS_SIG_LENGTH, securityBits: 144, meets160: false }),
});

/** The scheme a caller gets when it does not name one: the 160-bit leanSPHINCS set. */
export const DEFAULT_PQ_FRAME_SCHEME: PqFrameScheme = 'leansphincs-160';

/** `allowBelow160: true` is the explicit opt-in for `ml-dsa-44` and the 144-bit `leansphincs` set. */
export type PqFrameOptions = { allowBelow160?: boolean };

function pqParams(scheme: PqFrameScheme, options: PqFrameOptions = {}): Readonly<PqFrameParams> {
  const params = Object.prototype.hasOwnProperty.call(PQ_FRAME_SCHEMES, scheme) ? PQ_FRAME_SCHEMES[scheme] : undefined;

  if (!params) throw new StealthError('invalid-suite', `unknown EIP-8141 proof scheme: ${String(scheme)}`);
  if (!params.meets160 && options.allowBelow160 !== true) {
    throw new StealthError('invalid-suite', `${scheme} is below the 160-bit target (${params.securityBits} bits); pass { allowBelow160: true } to use it`);
  }

  return params;
}

/**
 * The claim key of a post-quantum proof frame: the full 32-byte `keccak256(pk)`, never a 20-byte
 * address. ML-DSA-44 (PR 12902) and leanSPHINCS (EIP-8141 after PR 12912) use the same rule, so a
 * wallet stores one 32-byte id per spend key and tests it with `HASCLAIM(verifier, key, msg)`.
 * The public key length is checked first, so a key of one scheme cannot be passed off as the other.
 */
export function pqClaimKey(scheme: PqFrameScheme, pk: Uint8Array, options: PqFrameOptions = {}): Uint8Array {
  assertLength(pk, pqParams(scheme, options).pkLength, `${scheme} public key`);

  return keccak_256(pk);
}

/** Claim key and `pk || sig` proof for either scheme. Lengths only; validity is the verifier's job. */
export function buildPqFrameProof(scheme: PqFrameScheme, pk: Uint8Array, sig: Uint8Array, options: PqFrameOptions = {}): PqFrameProof {
  const { sigLength } = pqParams(scheme, options);
  const key = pqClaimKey(scheme, pk, options);

  assertLength(sig, sigLength, `${scheme} signature`);

  return { key, proof: concatBytes(pk, sig) };
}

/** Splits a proof of either scheme into `pk` and `sig`; throws on any other length. */
export function parsePqFrameProof(scheme: PqFrameScheme, proof: Uint8Array, options: PqFrameOptions = {}): { pk: Uint8Array; sig: Uint8Array } {
  const { pkLength, sigLength } = pqParams(scheme, options);

  assertLength(proof, pkLength + sigLength, `${scheme} proof`);

  return { pk: proof.slice(0, pkLength), sig: proof.slice(pkLength) };
}

/** `key || msg || proof` for either scheme, with the claim key recomputed from the proof and compared. */
export function encodePqVerifierInput(
  scheme: PqFrameScheme,
  key: Uint8Array,
  msg: Uint8Array,
  proof: Uint8Array,
  options: PqFrameOptions = {},
): Uint8Array {
  assertLength(key, 32, 'claim key');
  assertLength(msg, 32, 'msg');

  const { pk } = parsePqFrameProof(scheme, proof, options);
  const expected = keccak_256(pk);
  let diff = 0;

  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) throw new StealthError('key-mismatch', 'claim key is not keccak256(pk) of the proof');

  return concatBytes(key, msg, proof);
}

/** The two leanSPHINCS sets: `leansphincs-160` (default) and the 144-bit `leansphincs` of EIP-8141 today. */
export type LeanSphincsScheme = Extract<PqFrameScheme, 'leansphincs-160' | 'leansphincs'>;

function leanSphincsScheme(scheme: LeanSphincsScheme): LeanSphincsScheme {
  if (scheme !== 'leansphincs-160' && scheme !== 'leansphincs') throw new StealthError('invalid-suite', `not a leanSPHINCS scheme: ${String(scheme)}`);

  return scheme;
}

/**
 * leanSPHINCS proof frame builder. No signing or verification here. Defaults to the 160-bit set (40-byte pk,
 * 6772-byte signature). The 144-bit set that EIP-8141's `LEANSPHINCS_VERIFIER` (0x81a3) checks today needs
 * `{ scheme: 'leansphincs', allowBelow160: true }`.
 */
export function buildLeanSphincsFrameProof(
  pk: Uint8Array,
  sig: Uint8Array,
  options: PqFrameOptions & { scheme?: LeanSphincsScheme } = {},
): PqFrameProof {
  return buildPqFrameProof(leanSphincsScheme(options.scheme ?? 'leansphincs-160'), pk, sig, options);
}

/**
 * The message leanSPHINCS signs inside the verifier: the 32-byte frame `msg` zero padded to the set's
 * `MSG_LEN`. For the 144-bit set that is four zero bytes (`leansphincs_verify(pk, msg + b"\x00" * 4, signature)`
 * in EIP-8141 after PR 12912). For the 160-bit set (`MSG_LEN = 40`) it is eight zero bytes: PROVISIONAL, the
 * same padding rule applied to the new length, until EIP-8141 specifies the 160-bit set.
 */
export function leanSphincsSignedMessage(msg: Uint8Array, options: PqFrameOptions & { scheme?: LeanSphincsScheme } = {}): Uint8Array {
  assertLength(msg, 32, 'msg');

  const scheme = leanSphincsScheme(options.scheme ?? 'leansphincs-160');

  pqParams(scheme, options);

  return concatBytes(msg, new Uint8Array(scheme === 'leansphincs-160' ? LEANSPHINCS160_MSG_LENGTH - 32 : 4));
}

/** Signs a 32-byte frame message with pure ML-DSA-65 and the empty context, then builds the proof. */
export function signMldsa65Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): PqFrameProof {
  assertLength(msg, 32, 'msg');
  if (!(secretKey instanceof Uint8Array)) throw new StealthError('invalid-key', 'secret key must be bytes');

  return buildPqFrameProof('ml-dsa-65', publicKey, ml_dsa65.sign(msg, secretKey));
}

/**
 * Off-chain model of an ML-DSA-65 verifier with the same layout as PR 12902 (`key || msg || pk || sig`,
 * claim key `keccak256(pk)`). No EIP assigns an ML-DSA-65 protocol verifier yet. Returns false, never throws.
 */
export function mldsa65VerifierModel(input: Uint8Array): boolean {
  if (!(input instanceof Uint8Array) || input.length !== 64 + MLDSA65_PK_LENGTH + MLDSA65_SIG_LENGTH) return false;

  const key = input.subarray(0, 32);
  const msg = input.subarray(32, 64);
  const pk = input.subarray(64, 64 + MLDSA65_PK_LENGTH);
  const sig = input.subarray(64 + MLDSA65_PK_LENGTH);
  const expected = keccak_256(pk);
  let diff = 0;

  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) return false;

  try {
    return ml_dsa65.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ 40-byte leanSPHINCS profile (flag)
 *
 * ethereum/EIPs PRs 12930, 12931 and 12932 (soispoke, open): variable-length claims
 * `k || m || key || msg` with 32 to 64 byte key and msg, a 40-byte extension of the signature hash
 * (`keccak40`: the first 40 output bytes of the Keccak-256 sponge over the same preimage), and a
 * leanSPHINCS verifier that checks the 40-byte message without padding. Off by default: the default
 * profile stays `pad8` (32-byte msg || 8 zero bytes). Pass `{ profile: 'sighash40' }` to opt in.
 */

/** `pad8`: today's provisional rule (32-byte msg || 8 zero bytes). `sighash40`: EIPs PR 12931/12932. */
export type LeanSphincs40Profile = 'pad8' | 'sighash40';
export const LEANSPHINCS40_DEFAULT_PROFILE: LeanSphincs40Profile = 'pad8';

/**
 * `keccak40(preimage)`: Keccak-f[1600], rate 136, domain byte 0x01, first 40 squeezed bytes. The first
 * 32 bytes are exactly `keccak256(preimage)`, so no extra permutation is needed.
 */
export function keccak40(preimage: Uint8Array): Uint8Array {
  return new Keccak(136, 0x01, 40).update(preimage).digest();
}

/**
 * The 40-byte message the 160-bit leanSPHINCS verifier checks.
 * - `pad8` (default): `msg` is the 32-byte frame message, zero padded to 40 bytes.
 * - `sighash40` (flag): `sigHash40` is the 40-byte signature hash (`keccak40` of the signing preimage),
 *   used as is. A 32-byte digest is refused: padding it would keep every collision of the digest.
 */
export function leanSphincs160Message(input: { profile?: LeanSphincs40Profile; msg?: Uint8Array; sigHash40?: Uint8Array }): Uint8Array {
  const profile = input.profile ?? LEANSPHINCS40_DEFAULT_PROFILE;

  if (profile === 'pad8') {
    if (!input.msg) throw new StealthError('invalid-length', 'pad8 profile needs the 32-byte msg');
    return leanSphincsSignedMessage(input.msg, { scheme: 'leansphincs-160' });
  }
  if (profile !== 'sighash40') throw new StealthError('invalid-suite', `unknown leanSPHINCS 40-byte profile: ${String(profile)}`);
  if (!input.sigHash40) throw new StealthError('invalid-length', 'sighash40 profile needs the 40-byte signature hash');
  assertLength(input.sigHash40, LEANSPHINCS160_MSG_LENGTH, 'sigHash40');

  return input.sigHash40.slice();
}

/** `claim = k || m || key || msg` (EIPs PR 12930): key and msg 32 to 64 bytes, key not all zero. */
export function encodeProofClaim(key: Uint8Array, msg: Uint8Array): Uint8Array {
  for (const [name, v] of [['key', key], ['msg', msg]] as const) {
    if (v.length < 32 || v.length > 64) throw new StealthError('invalid-length', `claim ${name} must be 32 to 64 bytes`);
  }
  if (key.every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');

  return concatBytes(Uint8Array.of(key.length, msg.length), key, msg);
}

/** `claim_length(data)` of EIPs PR 12930. Throws where the EIP's asserts fail. */
export function proofClaimLength(data: Uint8Array): number {
  if (data.length < 2) throw new StealthError('invalid-length', 'claim shorter than its two length bytes');
  const k = data[0]!;
  const m = data[1]!;

  if (k < 32 || k > 64 || m < 32 || m > 64) throw new StealthError('invalid-length', 'claim lengths must be 32 to 64');
  if (data.length < 2 + k + m) throw new StealthError('invalid-length', 'claim truncated');
  if (data.subarray(2, 2 + k).every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');

  return 2 + k + m;
}

/**
 * `resolve_claim(data, sig_hash_40)` of EIPs PR 12931: a msg of exactly 32 or 40 zero bytes stands for the
 * signature hash of that length; every other msg (also all-zero of other lengths) is literal.
 */
export function resolveProofClaim(data: Uint8Array, sigHash40: Uint8Array): Uint8Array {
  assertLength(sigHash40, 40, 'sigHash40');
  const end = proofClaimLength(data);
  const start = 2 + data[0]!;
  const m = data[1]!;

  if ((m === 32 || m === 40) && data.subarray(start, end).every((b) => b === 0)) {
    return concatBytes(data.slice(0, start), sigHash40.slice(0, m));
  }

  return data.slice(0, end);
}
