import { keccak_256 } from '@noble/hashes/sha3.js';

import { fromHex, toHex } from './bytes.ts';
import { PQ_FRAME_SCHEMES, type PqFrameScheme } from './eip8141.ts';
import { StealthError } from './errors.ts';

/**
 * Verifier pin: address AND code hash AND parameter set, never the address alone.
 *
 * On 11 Dec 2026 the leanSPHINCS set behind EIP-8141's 0x81a3 was replaced in place (36-byte key
 * instead of 32, new signature format; ethereum-magicians.org/t/30775/6). Nothing was live, but after
 * launch the same swap would silently change what every address-only integration verifies.
 *
 * - A verifier with runtime code (system contract, devnet stand-in, app verifier) is accepted only if
 *   keccak256(code), what EXTCODEHASH returns, is one of the reviewed hashes.
 * - A protocol precompile has no code, so EXTCODEHASH cannot pin it. It is accepted only if the caller
 *   allows precompiles AND known-answer tests pass through eth_call: at least one input that must verify
 *   and one that must not. A replaced parameter set fails the valid KAT.
 * - The parameter set id the caller reviewed must equal the one this package encodes for the scheme
 *   (lengths are part of the id), so a constant change here is a visible pin change for callers.
 */

/** Parameter set ids of the EIP-8141 proof schemes as this package encodes them. */
export const PQ_PARAM_SET_IDS: Readonly<Record<PqFrameScheme, string>> = Object.freeze(
  Object.fromEntries(
    (Object.keys(PQ_FRAME_SCHEMES) as PqFrameScheme[]).map((s) => [
      s,
      s + '/pk' + PQ_FRAME_SCHEMES[s].pkLength + '/sig' + PQ_FRAME_SCHEMES[s].sigLength,
    ]),
  ) as Record<PqFrameScheme, string>,
);

/** keccak256 of an account with no code (EXTCODEHASH of an existing account without code). */
export const EMPTY_CODE_HASH: string = toHex(keccak_256(new Uint8Array(0)));

export type VerifierPin = {
  scheme: PqFrameScheme;
  /** Verifier address on this chain. Defaults to the scheme's provisional EIP-8141 address; required for a 160-bit set, which has none yet. */
  address?: string;
  /** Parameter set the caller reviewed, e.g. PQ_PARAM_SET_IDS.leansphincs. */
  paramSet: string;
  /** Reviewed keccak256(runtime code) values. Required for a verifier that has code. */
  codeHashes?: readonly string[];
  /** Accept an address without code (protocol precompile), pinned by KATs instead of a code hash. */
  allowPrecompile?: boolean;
};

export type VerifierKat = { input: Uint8Array; valid: boolean };

export type VerifierIo = {
  /** eth_getCode(address). */
  getCode: (address: string) => Promise<string | null | undefined>;
  /** eth_call(address, data) returning the raw output. Needed for precompiles. */
  call?: (address: string, data: string) => Promise<string>;
};

export type PinnedVerifier =
  | { kind: 'contract'; address: string; codeHash: string; paramSet: string }
  | { kind: 'precompile'; address: string; katsPassed: number; paramSet: string };

const isHexAddress = (a: string) => /^0x[0-9a-fA-F]{40}$/.test(a);

/** A verifier output must be exactly one 32-byte word equal to 0 or 1. Anything else is a failure. */
export function parseVerifierWord(raw: string): boolean | null {
  if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(raw)) return null;
  const v = BigInt(raw);
  if (v === 1n) return true;
  if (v === 0n) return false;
  return null;
}

/**
 * Throws StealthError('unpinned-verifier', ...) unless the verifier at the pinned address is the one the
 * caller reviewed. Run it before trusting a verifier result, and again after every fork.
 */
export async function assertVerifierPinned(pin: VerifierPin, io: VerifierIo, kats: readonly VerifierKat[] = []): Promise<PinnedVerifier> {
  const params = Object.prototype.hasOwnProperty.call(PQ_FRAME_SCHEMES, pin.scheme) ? PQ_FRAME_SCHEMES[pin.scheme] : undefined;
  if (!params) throw new StealthError('invalid-suite', 'unknown EIP-8141 proof scheme: ' + String(pin.scheme));

  const address = (pin.address ?? params.verifier ?? '').toLowerCase();
  if (!isHexAddress(address)) throw new StealthError('unpinned-verifier', 'verifier address is not a 20-byte address');

  const expectedSet = PQ_PARAM_SET_IDS[pin.scheme];
  if (pin.paramSet !== expectedSet) {
    throw new StealthError('unpinned-verifier', 'parameter set ' + pin.paramSet + ' is not ' + expectedSet + ' as encoded here');
  }

  const code = ((await io.getCode(address)) ?? '0x').toLowerCase();
  if (code !== '0x' && !/^0x[0-9a-f]*$/.test(code)) throw new StealthError('unpinned-verifier', 'getCode returned non-hex');

  if (code.length > 2) {
    if (code.startsWith('0xef01')) throw new StealthError('unpinned-verifier', 'verifier address is a delegated EOA');
    const codeHash = toHex(keccak_256(fromHex(code)));
    const pins = new Set((pin.codeHashes ?? []).map((h) => h.toLowerCase()));
    if (!pins.has(codeHash.toLowerCase())) {
      throw new StealthError('unpinned-verifier', 'verifier code hash ' + codeHash + ' is not pinned');
    }
    return { kind: 'contract', address, codeHash, paramSet: expectedSet };
  }

  if (!pin.allowPrecompile) throw new StealthError('unpinned-verifier', 'no code at the verifier and precompiles are not allowed');
  if (!io.call) throw new StealthError('unpinned-verifier', 'a precompile verifier needs eth_call for its known-answer tests');
  if (!kats.some((k) => k.valid) || !kats.some((k) => !k.valid)) {
    throw new StealthError('unpinned-verifier', 'a precompile verifier needs at least one valid and one invalid known-answer test');
  }

  for (const [i, k] of kats.entries()) {
    let raw: string;
    try {
      raw = await io.call(address, toHex(k.input));
    } catch {
      throw new StealthError('unpinned-verifier', 'known-answer test ' + i + ': call failed');
    }
    const got = parseVerifierWord(raw);
    if (got === null) throw new StealthError('unpinned-verifier', 'known-answer test ' + i + ': output is not a 0/1 word');
    if (got !== k.valid) throw new StealthError('unpinned-verifier', 'known-answer test ' + i + ': expected ' + k.valid + ', got ' + got);
  }

  return { kind: 'precompile', address, katsPassed: kats.length, paramSet: expectedSet };
}
