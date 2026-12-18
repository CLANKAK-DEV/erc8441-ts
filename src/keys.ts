import { randomBytes } from '@noble/hashes/utils.js';

import { assertLength, bytesEqual, concatBytes } from './bytes.ts';
import { SCALAR_LENGTH, TRACKING_KEY_LENGTH } from './constants.ts';
import { assertScalar, isValidScalar, publicKeyOf } from './curve.ts';
import { StealthError } from './errors.ts';
import { encodeMetaAddress } from './meta.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

export type KeyGenOutput = {
  /** `spending_pk || viewing_pk_ec || ek`, 1250 bytes. Published through ERC-6538. */
  metaAddress: Uint8Array;
  /** `spending_sk`, 32 bytes. Never leaves the owner. */
  masterKey: Uint8Array;
  /** `viewing_ec || d || z`, 96 bytes. May be delegated to a scanning service. */
  trackingKey: Uint8Array;
};

/** Decoded 96-byte scheme 3 tracking key: `viewing_ec(32) || d(32) || z(32)` (ERC-8441 section 2.1). */
export type TrackingKey = {
  /** `viewing_ec`, 32-byte secp256k1 scalar. */
  viewingKey: Uint8Array;
  /** `d`, 32-byte ML-KEM KeyGen seed half. */
  d: Uint8Array;
  /** `z`, 32-byte ML-KEM KeyGen seed half. */
  z: Uint8Array;
};

/**
 * Serialize a scheme 3 tracking key as exactly 96 bytes: `viewing_ec(32) || d(32) || z(32)`
 * (ERC-8441 section 2.1). Throws on wrong component lengths or an invalid `viewing_ec` scalar.
 */
export function encodeTrackingKey(parts: TrackingKey): Uint8Array {
  assertLength(parts.viewingKey, SCALAR_LENGTH, 'viewing_ec');
  assertScalar(parts.viewingKey, 'viewing_ec');
  assertLength(parts.d, SCALAR_LENGTH, 'd');
  assertLength(parts.z, SCALAR_LENGTH, 'z');

  const trackingKey = concatBytes(parts.viewingKey, parts.d, parts.z);

  assertLength(trackingKey, TRACKING_KEY_LENGTH, 'tracking key');

  return trackingKey;
}

/**
 * Parse a 96-byte scheme 3 tracking key into `{ viewingKey, d, z }` (`viewing_ec || d || z`,
 * ERC-8441 section 2.1). Throws if the length is not 96 bytes or `viewing_ec` is not a valid scalar.
 */
export function decodeTrackingKey(trackingKey: Uint8Array): TrackingKey {
  assertLength(trackingKey, TRACKING_KEY_LENGTH, 'tracking key');

  const viewingKey = trackingKey.slice(0, SCALAR_LENGTH);

  assertScalar(viewingKey, 'viewing_ec');

  return {
    viewingKey,
    d: trackingKey.slice(SCALAR_LENGTH, 2 * SCALAR_LENGTH),
    z: trackingKey.slice(2 * SCALAR_LENGTH, TRACKING_KEY_LENGTH),
  };
}

/**
 * ERC-8441 section 2.1 key generation from a 128-byte seed
 * `spending_seed(32) || viewing_ec_seed(32) || d(32) || z(32)`. Deterministic. Throws on a seed of
 * another length, an invalid spending or viewing scalar, or a spending seed equal to the viewing
 * seed, `d` or `z`.
 */
export function generateKeys(seed: Uint8Array, suite: HybridSuite = SCHEME_3): KeyGenOutput {
  assertLength(seed, suite.keygenSeedLength, 'keygen seed');

  const spendingSeed = seed.slice(0, SCALAR_LENGTH);
  const viewingSeed = seed.slice(SCALAR_LENGTH, 2 * SCALAR_LENGTH);
  const kemSeed = seed.slice(2 * SCALAR_LENGTH);

  if (!isValidScalar(spendingSeed) || !isValidScalar(viewingSeed)) {
    throw new StealthError('invalid-scalar', 'spending_seed and viewing_ec_seed must be valid scalars');
  }

  // For ML-KEM the KEM seed is `d || z`. Other backends are split into 32-byte chunks the same way.
  const kemParts: Uint8Array[] = [];

  for (let at = 0; at < kemSeed.length; at += SCALAR_LENGTH) {
    kemParts.push(kemSeed.slice(at, at + SCALAR_LENGTH));
  }

  if ([viewingSeed, ...kemParts].some((other) => bytesEqual(spendingSeed, other))) {
    throw new StealthError('invalid-key', 'spending_seed must differ from viewing_ec_seed, d and z');
  }

  const { ek } = suite.kem.keygen(kemSeed);
  const trackingKey = kemSeed.length === 2 * SCALAR_LENGTH
    ? encodeTrackingKey({
      viewingKey: viewingSeed,
      d: kemSeed.slice(0, SCALAR_LENGTH),
      z: kemSeed.slice(SCALAR_LENGTH, 2 * SCALAR_LENGTH),
    })
    : concatBytes(viewingSeed, kemSeed);

  assertLength(trackingKey, suite.trackingKeyLength, 'tracking key');

  return {
    metaAddress: encodeMetaAddress({
      spendingPublicKey: publicKeyOf(spendingSeed),
      viewingPublicKey: publicKeyOf(viewingSeed),
      encapsulationKey: ek,
    }, suite),
    masterKey: spendingSeed,
    trackingKey,
  };
}

/** Fresh keys from the platform CSPRNG. */
export function generateRandomKeys(suite: HybridSuite = SCHEME_3): { seed: Uint8Array } & KeyGenOutput {
  for (;;) {
    const seed = randomBytes(suite.keygenSeedLength);

    try {
      return { seed, ...generateKeys(seed, suite) };
    } catch (error) {
      // A random seed fails with probability about 2^-127. Draw again rather than surface it.
      if (!(error instanceof StealthError)) {
        throw error;
      }
    }
  }
}
