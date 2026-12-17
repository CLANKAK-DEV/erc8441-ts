import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { mnemonicToSeedSync } from '@scure/bip39';

import { concatBytes, utf8ToBytes } from './bytes.ts';
import { StealthError } from './errors.ts';
import { normalizePhrase } from './erc8499.ts';

/**
 * SLIP-0021 nodes and SLIP-0027 input values (satoshilabs/slips, slip-0027.md, initial commit
 * 059d2025, 1 December 2026). EXPERIMENTAL: nothing in this package derives from these by default.
 *
 * SLIP-0021: `m = HMAC-SHA512("Symmetric key seed", S)`,
 * `ChildNode(N, label) = HMAC-SHA512(N[0:32], 0x00 || label)`, `Key(N) = N[32:64]`.
 * SLIP-0027: an input value is `Key(N)[0:length]` at
 * `m / <context labels> / <scheme label> / <key pair labels> / <input labels>`.
 */

export const SLIP21_MASTER_KEY = 'Symmetric key seed';

/** The SLIP-0021 master node of a master secret `S`. Secret. */
export function slip21MasterNode(masterSecret: Uint8Array): Uint8Array {
  if (masterSecret.length === 0) {
    throw new StealthError('invalid-length', 'SLIP-0021 master secret must not be empty');
  }

  return hmac(sha512, utf8ToBytes(SLIP21_MASTER_KEY), masterSecret);
}

/** `ChildNode(N, label)`. A label is a byte string; strings are taken as UTF-8. Secret. */
export function slip21ChildNode(node: Uint8Array, label: string | Uint8Array): Uint8Array {
  if (node.length !== 64) {
    throw new StealthError('invalid-length', 'SLIP-0021 node must be 64 bytes');
  }

  const bytes = typeof label === 'string' ? utf8ToBytes(label) : label;

  if (bytes.length === 0) {
    throw new StealthError('invalid-length', 'SLIP-0021 label must not be empty');
  }

  return hmac(sha512, node.slice(0, 32), concatBytes(new Uint8Array([0]), bytes));
}

/** `Key(N) = N[32:64]`. Secret. */
export function slip21Key(node: Uint8Array): Uint8Array {
  if (node.length !== 64) {
    throw new StealthError('invalid-length', 'SLIP-0021 node must be 64 bytes');
  }

  return node.slice(32, 64);
}

/** The node at `m / labels`. */
export function slip21NodeAt(masterSecret: Uint8Array, labels: readonly string[]): Uint8Array {
  let node = slip21MasterNode(masterSecret);

  for (const label of labels) {
    const next = slip21ChildNode(node, label);

    node.fill(0);
    node = next;
  }

  return node;
}

/** A SLIP-0027 input value: `Key(m / labels)[0:length]`. Secret. */
export function slip0027InputValue(masterSecret: Uint8Array, labels: readonly string[], length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 1 || length > 32) {
    throw new StealthError('invalid-length', 'SLIP-0027 input value length must be 1 to 32 bytes');
  }

  const node = slip21NodeAt(masterSecret, labels);
  const value = node.slice(32, 32 + length);

  node.fill(0);

  return value;
}

/** SLIP-0027 integer label: shortest decimal ASCII, no leading zeros. */
export function slip0027IntegerLabel(value: number): string {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new StealthError('invalid-length', 'SLIP-0027 integer label must be a non-negative safe integer');
  }

  return String(value);
}

/** The BIP-39 seed `S` of an English phrase, used as the SLIP-0021 master secret. Secret. */
export function slip0027MasterSecretFromPhrase(phrase: string, passphrase = ''): Uint8Array {
  return mnemonicToSeedSync(normalizePhrase(phrase), passphrase);
}
