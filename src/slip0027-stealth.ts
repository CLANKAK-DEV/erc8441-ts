import { concatBytes } from './bytes.ts';
import { isValidScalar } from './curve.ts';
import { StealthError } from './errors.ts';
import { generateKeys, type KeyGenOutput } from './keys.ts';
import {
  slip21ChildNode,
  slip0027InputValue,
  slip0027IntegerLabel,
  slip0027MasterSecretFromPhrase,
  slip21NodeAt,
} from './slip0027.ts';

/**
 * EXPERIMENTAL, PROVISIONAL: ERC-8441 scheme 3 keys from one BIP-39 seed through SLIP-0027.
 *
 * Follows the shape SatoshiLabs sketched for ERC-8441 in satoshilabs/slips issue 2134
 * (16 December 2026): the ERC-8441 seed is an ML-KEM-768 key pair and two secp256k1 key pairs,
 * derived below the account with ERC-8441 as a script type. The first label is not settled
 * (ethereum-magicians.org/t/30375/47), and SLIP-0027 has no secp256k1 row yet, so every path label
 * here is provisional and every output can change. Nothing calls this unless the caller passes
 * `{ experimental: true }`.
 *
 * Provisional path:
 *   m / <first label> / "60" / <account> / "erc-8441" / <index> / <role> / <scheme label> / <input label>
 * role "spend" or "view" sits above the scheme label so that the node at
 *   m / <first label> / "60" / <account> / "erc-8441" / <index> / "view"
 * determines both viewing keys of one meta-address and no spending key (Zealynx on Magicians 30792).
 */

export const SLIP0027_STEALTH_STATUS = 'provisional until the SLIP-0027 first label and the secp256k1 row settle';
/** Placeholder from the SLIP-0027 examples. Not settled. */
export const SLIP0027_STEALTH_FIRST_LABEL = 'SLIP-9999';
export const SLIP0027_STEALTH_COIN_TYPE = '60';
export const SLIP0027_STEALTH_SCRIPT_TYPE = 'erc-8441';
export const SLIP0027_STEALTH_ROLE_SPEND = 'spend';
export const SLIP0027_STEALTH_ROLE_VIEW = 'view';
/** Provisional scheme label: SLIP-0027 has no secp256k1 row yet. */
export const SLIP0027_SECP256K1_SCHEME = 'secp256k1';
/** Provisional input label for the secp256k1 secret scalar. */
export const SLIP0027_SECP256K1_INPUT = 'sk';

export type Slip0027StealthOptions = {
  /** Required. The derivation is experimental and its labels are provisional. */
  experimental: true;
  passphrase?: string;
  account?: number;
  index?: number;
  /** Override the provisional first label, to recompute vectors once it settles. */
  firstLabel?: string;
};

export type Slip0027StealthResult = KeyGenOutput & {
  status: string;
  paths: {
    viewIndexNode: string[];
    spendingScalar: string[];
    viewingScalar: string[];
    kemD: string[];
    kemZ: string[];
  };
  /** Retry counters appended after `sk` when a candidate scalar was invalid (almost never). */
  retries: { spending: number; viewing: number };
  spendingScalar: Uint8Array;
  viewingScalar: Uint8Array;
  /** `d || z`, 64 bytes. */
  kemSeed: Uint8Array;
  /** `spending || viewing || d || z`, the 128-byte ERC-8441 key generation seed. */
  seed8441: Uint8Array;
  /**
   * The 64-byte viewing index node of this meta-address. Its first half derives the viewing keys and
   * its second half is `Key(node)`. Hand a scanner this node, one per meta-address, never a parent.
   */
  viewIndexNode: Uint8Array;
};

function requireFlag(options: Slip0027StealthOptions): void {
  if (!options || options.experimental !== true) {
    throw new StealthError('invalid-key', 'SLIP-0027 stealth derivation is experimental: pass { experimental: true }');
  }
}

function context(options: Slip0027StealthOptions): string[] {
  const first = options.firstLabel ?? SLIP0027_STEALTH_FIRST_LABEL;

  if (first.length === 0) {
    throw new StealthError('invalid-length', 'first label must not be empty');
  }

  return [
    first,
    SLIP0027_STEALTH_COIN_TYPE,
    slip0027IntegerLabel(options.account ?? 0),
    SLIP0027_STEALTH_SCRIPT_TYPE,
    slip0027IntegerLabel(options.index ?? 0),
  ];
}

/** Path of the viewing index node of one meta-address. */
export function slip0027ViewIndexPath(options: Slip0027StealthOptions): string[] {
  requireFlag(options);

  return [...context(options), SLIP0027_STEALTH_ROLE_VIEW];
}

function scalarAt(masterSecret: Uint8Array, base: string[]): { scalar: Uint8Array; retry: number; path: string[] } {
  for (let retry = 0; retry < 256; retry++) {
    const path = retry === 0 ? base : [...base, slip0027IntegerLabel(retry)];
    const candidate = slip0027InputValue(masterSecret, path, 32);

    if (isValidScalar(candidate)) {
      return { scalar: candidate, retry, path };
    }
  }

  throw new StealthError('invalid-scalar', 'no valid secp256k1 scalar in 256 retries');
}

function derive(masterSecret: Uint8Array, options: Slip0027StealthOptions): Slip0027StealthResult {
  const ctx = context(options);
  const spendBase = [...ctx, SLIP0027_STEALTH_ROLE_SPEND, SLIP0027_SECP256K1_SCHEME, SLIP0027_SECP256K1_INPUT];
  const viewBase = [...ctx, SLIP0027_STEALTH_ROLE_VIEW, SLIP0027_SECP256K1_SCHEME, SLIP0027_SECP256K1_INPUT];
  const kemBase = [...ctx, SLIP0027_STEALTH_ROLE_VIEW, 'ML-KEM-768'];
  const spending = scalarAt(masterSecret, spendBase);
  const viewing = scalarAt(masterSecret, viewBase);
  const d = slip0027InputValue(masterSecret, [...kemBase, 'd'], 32);
  const z = slip0027InputValue(masterSecret, [...kemBase, 'z'], 32);
  const kemSeed = concatBytes(d, z);
  const seed8441 = concatBytes(spending.scalar, viewing.scalar, kemSeed);
  const viewPath = [...ctx, SLIP0027_STEALTH_ROLE_VIEW];
  const viewNode = slip21NodeAt(masterSecret, viewPath);

  return {
    ...generateKeys(seed8441),
    status: SLIP0027_STEALTH_STATUS,
    paths: {
      viewIndexNode: viewPath,
      spendingScalar: spending.path,
      viewingScalar: viewing.path,
      kemD: [...kemBase, 'd'],
      kemZ: [...kemBase, 'z'],
    },
    retries: { spending: spending.retry, viewing: viewing.retry },
    spendingScalar: spending.scalar,
    viewingScalar: viewing.scalar,
    kemSeed,
    seed8441,
    viewIndexNode: viewNode,
  };
}

/** Scheme 3 keys from a BIP-39 phrase through SLIP-0027. Experimental, provisional. */
export function slip0027StealthFromPhrase(phrase: string, options: Slip0027StealthOptions): Slip0027StealthResult {
  requireFlag(options);

  const masterSecret = slip0027MasterSecretFromPhrase(phrase, options.passphrase ?? '');

  try {
    return derive(masterSecret, options);
  } finally {
    masterSecret.fill(0);
  }
}

/** Scheme 3 keys from a raw master secret `S` (16 to 64 bytes) through SLIP-0027. Experimental, provisional. */
export function slip0027StealthFromSeed(masterSecret: Uint8Array, options: Slip0027StealthOptions): Slip0027StealthResult {
  requireFlag(options);

  if (masterSecret.length < 16 || masterSecret.length > 64) {
    throw new StealthError('invalid-length', 'master secret must be 16 to 64 bytes');
  }

  return derive(masterSecret, options);
}

/**
 * The viewing keys from the 64-byte viewing index node (both halves). A SLIP-0021 node is needed
 * because its first half derives children. Experimental, provisional.
 */
export function slip0027TrackingKeyFromViewNodeData(
  viewIndexNode: Uint8Array,
  options: Slip0027StealthOptions,
): { trackingKey: Uint8Array; viewingScalar: Uint8Array; kemSeed: Uint8Array } {
  requireFlag(options);

  if (viewIndexNode.length !== 64) {
    throw new StealthError('invalid-length', 'viewing index node must be 64 bytes');
  }

  // Descend relative to the given node: walk labels below it.
  const walk = (labels: string[]): Uint8Array => {
    let node: Uint8Array = viewIndexNode.slice();

    for (const label of labels) {
      node = slip21ChildNode(node, label);
    }

    const key = node.slice(32, 64);

    node.fill(0);

    return key;
  };

  let viewing: Uint8Array | undefined;

  for (let retry = 0; retry < 256 && viewing === undefined; retry++) {
    const labels = [SLIP0027_SECP256K1_SCHEME, SLIP0027_SECP256K1_INPUT, ...(retry === 0 ? [] : [slip0027IntegerLabel(retry)])];
    const candidate = walk(labels);

    if (isValidScalar(candidate)) {
      viewing = candidate;
    }
  }

  if (viewing === undefined) {
    throw new StealthError('invalid-scalar', 'no valid secp256k1 scalar in 256 retries');
  }

  const kemSeed = concatBytes(walk(['ML-KEM-768', 'd']), walk(['ML-KEM-768', 'z']));

  return { trackingKey: concatBytes(viewing, kemSeed), viewingScalar: viewing, kemSeed };
}


/** The 64-byte viewing index node, for handing to a scanner. Experimental, provisional. */
export function slip0027ViewIndexNodeFromPhrase(phrase: string, options: Slip0027StealthOptions): Uint8Array {
  const path = slip0027ViewIndexPath(options);
  const masterSecret = slip0027MasterSecretFromPhrase(phrase, options.passphrase ?? '');

  try {
    return slip21NodeAt(masterSecret, path);
  } finally {
    masterSecret.fill(0);
  }
}

