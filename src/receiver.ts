import { fromHex, toHex, type Hex } from './bytes.ts';
import { SCALAR_LENGTH } from './constants.ts';
import { assertScalar, publicKeyOf } from './curve.ts';
import { StealthError } from './errors.ts';
import { generateKeys } from './keys.ts';
import { encodeMetaAddress } from './meta.ts';
import { spendKey } from './methods.ts';
import { createScanner, scanAnnouncement, scanAnnouncements, type AnnouncementFields, type Match, type Scanner } from './scanner.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/** An announcement tagged with the chain ID where it was observed (ERC-8441 section 2.5). */
export type ChainAnnouncement = AnnouncementFields & {
  chainId: number | bigint;
};

/** A match tagged with its normalized chain ID, deduplicated per `(chainId, stealthAddress)`. */
export type ChainMatch = Match & {
  chainId: bigint;
};

/** Canonical per-chain deduplication key `${chainId}:${stealthAddress.toLowerCase()}` (ERC-8441 section 2.5). */
export function deduplicationKey(chainId: bigint, stealthAddress: Hex): string {
  return `${chainId}:${stealthAddress.toLowerCase()}`;
}

/**
 * Scan announcements across multiple chains, deduplicating matches by `(chainId, stealthAddress)`
 * (ERC-8441 section 2.5). Replays on the same chain collapse to one match, while the same
 * announcement replayed on another chain is preserved as its own per-chain match.
 */
export function scanAnnouncementsByChain(scanner: Scanner, announcements: Iterable<ChainAnnouncement>): ChainMatch[] {
  const seen = new Set<string>();
  const matches: ChainMatch[] = [];

  for (const announcement of announcements) {
    const match = scanAnnouncement(scanner, announcement);

    if (match === null || match.chainId === undefined) {
      continue;
    }

    const key = deduplicationKey(match.chainId, match.stealthAddress);

    if (!seen.has(key)) {
      seen.add(key);
      matches.push(match as ChainMatch);
    }
  }

  return matches;
}

/** Either the 128-byte keygen seed, or `spending_sk` and the 96-byte tracking key, as bytes or hex. */
export type ReceiverKeys =
  | { seed: Uint8Array | string }
  | { spendingKey: Uint8Array | string; trackingKey: Uint8Array | string };

/**
 * A key-holding receiver handle. Keys are parsed and expanded once (secp256k1 scalars and the
 * ML-KEM decapsulation key) and reused by every call. {@link Receiver.close} zero-fills every
 * secret buffer the handle owns; any call after it throws.
 */
export type Receiver = {
  /** `spending_pk || viewing_pk_ec || ek`, the ERC-6538 meta-address. */
  readonly publicMetaAddress: Uint8Array;
  readonly publicMetaAddressHex: Hex;
  readonly closed: boolean;
  scan(announcements: Iterable<AnnouncementFields>): Match[];
  scanByChain(announcements: Iterable<ChainAnnouncement>): ChainMatch[];
  scanOne(announcement: AnnouncementFields): Match | null;
  /** The one-time private key for a match. Checked against the stealth address before it is returned. */
  deriveStealthKey(match: Match): Uint8Array;
  close(): void;
};

const SECRETS = new WeakMap<Receiver, Uint8Array[]>();

/** Test hook: the secret buffers a receiver owns. Not exported from the package entry point. */
export function secretBuffersOf(receiver: Receiver): readonly Uint8Array[] {
  return SECRETS.get(receiver) ?? [];
}

function ownedBytes(value: Uint8Array | string): Uint8Array {
  return typeof value === 'string' ? fromHex(value) : value.slice();
}

/**
 * Open a receiver from a seed or from `spending_sk` + tracking key. Inputs are copied, so the
 * caller keeps ownership of (and responsibility for) its own buffers.
 */
export function createReceiver(keys: ReceiverKeys, suite: HybridSuite = SCHEME_3): Receiver {
  let spendingKey: Uint8Array;
  let trackingKey: Uint8Array;

  if ('seed' in keys) {
    const seed = ownedBytes(keys.seed);

    try {
      const generated = generateKeys(seed, suite);

      spendingKey = generated.masterKey;
      trackingKey = generated.trackingKey;
    } finally {
      seed.fill(0);
    }
  } else {
    spendingKey = ownedBytes(keys.spendingKey);
    trackingKey = ownedBytes(keys.trackingKey);
  }

  let scanner: Scanner;

  try {
    if (spendingKey.length !== SCALAR_LENGTH) {
      throw new StealthError('invalid-length', `spending key must be ${SCALAR_LENGTH} bytes`);
    }

    assertScalar(spendingKey, 'spending key');
    scanner = createScanner(trackingKey, publicKeyOf(spendingKey), suite);
  } catch (error) {
    spendingKey.fill(0);
    throw error;
  } finally {
    trackingKey.fill(0);
  }

  const publicMetaAddress = encodeMetaAddress({
    spendingPublicKey: scanner.spendingPublicKey,
    viewingPublicKey: scanner.viewingPublicKey,
    encapsulationKey: scanner.encapsulationKey,
  }, suite);
  const publicMetaAddressHex = toHex(publicMetaAddress);
  let closed = false;

  const live = (): Scanner => {
    if (closed) {
      throw new StealthError('invalid-key', 'receiver is closed');
    }

    return scanner;
  };

  const receiver: Receiver = {
    get publicMetaAddress() {
      return publicMetaAddress.slice();
    },
    publicMetaAddressHex,
    get closed() {
      return closed;
    },
    scan: (announcements) => scanAnnouncements(live(), announcements),
    scanByChain: (announcements) => scanAnnouncementsByChain(live(), announcements),
    scanOne: (announcement) => scanAnnouncement(live(), announcement),
    deriveStealthKey: (match) => {
      live();

      return spendKey(spendingKey, match);
    },
    close: () => {
      if (closed) {
        return;
      }

      closed = true;

      for (const buffer of SECRETS.get(receiver) ?? []) {
        buffer.fill(0);
      }
    },
  };

  SECRETS.set(receiver, [spendingKey, scanner.viewingKey, scanner.decapsulationKey]);

  return Object.freeze(receiver);
}
