import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

import { concatBytes, utf8ToBytes } from './bytes.ts';
import { StealthError } from './errors.ts';

/**
 * ERC-8499 (Hash-Based Key Derivation from BIP-39) as merged with sub-roots (ethereum/ERCs PR 2370,
 * merge 5653da1b, 15 Dec 2026): the root secret `R` of a phrase, sub-roots `K` under it, the
 * fingerprint of a sub-root, and stateless seeds, stateful seeds and application secrets under a
 * sub-root. Hash functions only: no BIP-32 and no elliptic curve, so a quantum break of the phrase's
 * ECDSA keys reveals nothing derived here.
 *
 * Breaking change against earlier drafts (and against erc8441-ts 0.2.x): every seed and secret is
 * derived from a sub-root, never from `R` directly. For the same phrase `S` and `R` are unchanged and
 * every seed, secret and fingerprint differs. See docs/ERC-8499-SUBROOTS.md.
 *
 * Only the English wordlist is supported, which ERC-8499 allows.
 */

export const ERC8499_SALT = 'HBKD/v1';
export const ERC8499_ROOT_LENGTH = 64;
export const ERC8499_PURPOSE_STATELESS = 0x01;
export const ERC8499_PURPOSE_STATEFUL = 0x02;
export const ERC8499_PURPOSE_APP_SECRET = 0x03;
const MAX_ACCOUNT = 0xffff_ffff;
const MIN_LENGTH = 32;
const MAX_LENGTH = 16_320;

/**
 * Brings what a user typed into the form ERC-8499 hashes: NFKD, lower case, single spaces. Throws on a
 * word outside the English list or a failed BIP-39 checksum (ERC-8499 MUST reject both).
 */
export function normalizePhrase(phrase: string): string {
  const normalized = phrase.normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' ');

  if (!validateMnemonic(normalized, wordlist)) {
    throw new StealthError('invalid-key', 'not a valid BIP-39 phrase (English list) with a correct checksum');
  }

  return normalized;
}

/** `R = HKDF-Extract(salt = "HBKD/v1", IKM = BIP39-Seed(M, P))`, 64 bytes. Secret. */
export function erc8499Root(phrase: string, passphrase = ''): Uint8Array {
  const seed = mnemonicToSeedSync(normalizePhrase(phrase), passphrase);

  return hkdfExtract(seed);
}

/** `R` from at least 32 bytes of CSPRNG input, for a key holder without a phrase. */
export function erc8499RandomRoot(ikm: Uint8Array): Uint8Array {
  if (ikm.length < 32) {
    throw new StealthError('invalid-length', 'ERC-8499 random input must be at least 32 bytes');
  }

  return hkdfExtract(ikm);
}

/** `info = purpose || be32(account) || be16(L) || len8(name) || name || tail`. */
export function erc8499Info(purpose: number, account: number, length: number, name: Uint8Array, tail: Uint8Array = new Uint8Array()): Uint8Array {
  if (!Number.isInteger(account) || account < 0 || account > MAX_ACCOUNT) {
    throw new StealthError('invalid-length', 'ERC-8499 account must be an integer in [0, 2^32 - 1]');
  }

  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
    throw new StealthError('invalid-length', `ERC-8499 length must be in [${MIN_LENGTH}, ${MAX_LENGTH}]`);
  }

  if (name.length < 1 || name.length > 255) {
    throw new StealthError('invalid-length', 'ERC-8499 name or label must be 1 to 255 bytes');
  }

  const head = new Uint8Array(8);
  const view = new DataView(head.buffer);

  view.setUint8(0, purpose);
  view.setUint32(1, account, false);
  view.setUint16(5, length, false);
  view.setUint8(7, name.length);

  return concatBytes(head, name, tail);
}

/**
 * `secret = HKDF-Expand(K, 0x03 || be32(account) || be16(L) || len8(label) || label, L)`. Secret.
 *
 * `subRoot` MUST be a sub-root (`erc8499SubRoot`): the chain's, or one under the application's own
 * label. ERC-8499 forbids deriving a secret from a root directly. The bytes cannot tell the two apart,
 * so passing `R` silently gives the value of earlier drafts.
 */
export function erc8499AppSecret(subRoot: Uint8Array, label: string, account = 0, length = 32): Uint8Array {
  assertRoot(subRoot);

  const info = erc8499Info(ERC8499_PURPOSE_APP_SECRET, account, length, utf8ToBytes(label));

  return expand(sha512, subRoot, info, length);
}

/** Purpose byte of a sub-root (ERC-8499 with sub-roots, ethereum/ERCs PR 2370). */
export const ERC8499_PURPOSE_SUB_ROOT = 0x04;
/** Purpose byte of a sub-root's fingerprint (ERCs PR 2370 head 2f158bcd). */
export const ERC8499_PURPOSE_FINGERPRINT = 0x05;
/** The chain label of every EVM chain, whatever its chain ID. */
export const ERC8499_EVM_CHAIN_LABEL = 'slip44:60';
const CHAIN_PREFIX = 'slip44:';

/** True for `slip44:<coin type>`, the coin type in decimal without leading zeros and below 2^31. */
export function isErc8499ChainLabel(label: string): boolean {
  if (!label.startsWith(CHAIN_PREFIX)) return false;
  const n = label.slice(CHAIN_PREFIX.length);
  return /^(0|[1-9][0-9]*)$/.test(n) && Number(n) < 2 ** 31;
}

/** `info = 0x04 || be16(64) || len8(label) || label`, the info of a sub-root. No account. */
export function erc8499SubRootInfo(label: string): Uint8Array {
  if (!/^[\x21-\x7e]{1,255}$/.test(label)) {
    throw new StealthError('invalid-length', 'ERC-8499 sub-root label must be 1 to 255 printable ASCII bytes without space');
  }
  if (!isErc8499ChainLabel(label) && !(label.indexOf('/') > 0)) {
    throw new StealthError('invalid-key', 'ERC-8499 sub-root label must be slip44:<coin type> or definer/name');
  }
  const name = utf8ToBytes(label);
  return concatBytes(Uint8Array.of(ERC8499_PURPOSE_SUB_ROOT, 0x00, 0x40, name.length), name);
}

/**
 * `K = HKDF-Expand(parent, 0x04 || be16(64) || len8(label) || label, 64)`, a sub-root (ERC-8499). `parent` is a root or a sub-root. Pass `parentIsRoot = false` when deriving a
 * nested sub-root: a chain label is refused there. Secret.
 */
export function erc8499SubRoot(parent: Uint8Array, label: string, parentIsRoot = true): Uint8Array {
  assertRoot(parent);
  if (!parentIsRoot && isErc8499ChainLabel(label)) {
    throw new StealthError('invalid-key', 'ERC-8499 chain label is only allowed directly under a root');
  }
  return expand(sha512, parent, erc8499SubRootInfo(label), ERC8499_ROOT_LENGTH);
}

/** `seed = HKDF-Expand(K, 0x01 || be32(account) || be16(L) || len8(t) || t, L)`, a stateless seed under a sub-root. Secret. */
export function erc8499StatelessSeed(subRoot: Uint8Array, keyType: string, length: number, account = 0): Uint8Array {
  assertRoot(subRoot);
  return expand(sha512, subRoot, erc8499Info(ERC8499_PURPOSE_STATELESS, account, length, utf8ToBytes(keyType)), length);
}

/**
 * `seed = HKDF-Expand(K, 0x02 || be32(account) || be16(L) || len8(t) || t || context || instance, L)`,
 * the optional stateful seed. `context` and `instance` are 32 bytes each. Secret.
 */
export function erc8499StatefulSeed(subRoot: Uint8Array, keyType: string, context: Uint8Array, instance: Uint8Array, length = 32, account = 0): Uint8Array {
  assertRoot(subRoot);
  if (context.length !== 32 || instance.length !== 32) {
    throw new StealthError('invalid-length', 'ERC-8499 context and instance must be 32 bytes each');
  }
  return expand(sha512, subRoot, erc8499Info(ERC8499_PURPOSE_STATEFUL, account, length, utf8ToBytes(keyType), concatBytes(context, instance)), length);
}

/**
 * `fingerprint = HKDF-Expand(K, 0x05 || be16(4), 4)`, 8 hex digits. Derived from a sub-root, never from a
 * root. Show it with the sub-root's label. Not secret, but a passphrase guess can be tested against it.
 */
export function erc8499Fingerprint(subRoot: Uint8Array): string {
  assertRoot(subRoot);
  const fp = expand(sha512, subRoot, Uint8Array.of(ERC8499_PURPOSE_FINGERPRINT, 0x00, 0x04), 4);
  return Array.from(fp, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The sub-root of a chain (default every EVM chain, `slip44:60`) straight from a phrase. Secret. */
export function erc8499ChainSubRoot(phrase: string, passphrase = '', label: string = ERC8499_EVM_CHAIN_LABEL): Uint8Array {
  if (!isErc8499ChainLabel(label)) {
    throw new StealthError('invalid-key', 'expected a chain label slip44:<coin type>');
  }
  const root = erc8499Root(phrase, passphrase);
  try {
    return erc8499SubRoot(root, label);
  } finally {
    root.fill(0);
  }
}

function hkdfExtract(ikm: Uint8Array): Uint8Array {
  return extract(sha512, ikm, utf8ToBytes(ERC8499_SALT));
}

function assertRoot(root: Uint8Array): void {
  if (root.length !== ERC8499_ROOT_LENGTH) {
    throw new StealthError('invalid-length', 'ERC-8499 root or sub-root must be 64 bytes');
  }
}
