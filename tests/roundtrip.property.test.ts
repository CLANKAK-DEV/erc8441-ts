import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import * as sdk from '@ephmoney/stealth-receive';
import { describe, expect, it } from 'vitest';

import { bytes, decodeBytesAt, encodeArguments } from '../src/abi.ts';
import { concatBytes, fromHex, toHex, type Hex } from '../src/bytes.ts';
import { checksumAddress, isValidScalar, publicKeyOf } from '../src/curve.ts';
import {
  ANNOUNCEMENT_TOPIC,
  ANNOUNCER,
  bindScanner,
  checkStealthAddress,
  createScannerSet,
  decodeAnnouncementLog,
  decodeMetaAddress,
  encodeAnnounceFor,
  erc20TransferMetadata,
  generateKeys,
  generateStealthAddress,
  nativeTransferMetadata,
  scanAnnouncement,
  scanLog,
  spendKey,
  type AnnouncementLog,
} from '../src/index.ts';

/**
 * Seeded round trips, RECEIVERS random receivers per scheme, one payment each:
 * keys, sender, `announce` calldata, log, decoder, scan, one-time key, signature.
 *
 * Scheme 3 is this package on both sides. This package has no scheme 1 sender or scanner, so in the
 * scheme 1 trips @ephmoney/stealth-receive derives and scans, and this package encodes the calldata
 * and decodes the log.
 *
 * Deterministic by default. ROUNDTRIP_SEED overrides the seed; every failure names the receiver.
 */

const SEED = Number(process.env.ROUNDTRIP_SEED ?? 20261216);
const RECEIVERS = 200;
/** Receivers that scan the whole log, not only their own payment and a neighbour's. */
const FULL_SCANS = 5;

/** mulberry32, enough to spread test inputs. Never a source of real keys. */
function prng(seed: number): (length: number) => Uint8Array {
  let state = seed >>> 0;

  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;

    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);

    return (t ^ (t >>> 14)) >>> 24;
  };

  return (length) => Uint8Array.from({ length }, next);
}

type Random = ReturnType<typeof prng>;

function scalar(random: Random): Uint8Array {
  for (;;) {
    const candidate = random(32);

    if (isValidScalar(candidate)) {
      return candidate;
    }
  }
}

/** ERC-5564 metadata after the view tag: nothing, a native amount or an ERC-20 amount. */
function tokenMetadata(random: Random): Uint8Array {
  const amount = BigInt(toHex(random(12)));

  switch (random(1)[0]! % 3) {
    case 0:
      return new Uint8Array(0);
    case 1:
      return nativeTransferMetadata(0, amount).slice(1);
    default:
      return erc20TransferMetadata(0, random(20), amount).slice(1);
  }
}

/** The log the Announcer emits for `announce` calldata, read back with the package's decoder. */
function announced(calldata: Hex, caller: Uint8Array): AnnouncementLog {
  const args = fromHex(calldata).slice(4);
  const log = decodeAnnouncementLog({
    address: ANNOUNCER,
    topics: [ANNOUNCEMENT_TOPIC, toHex(args.slice(0, 32)), toHex(args.slice(32, 64)), toHex(concatBytes(new Uint8Array(12), caller))],
    data: toHex(encodeArguments([bytes(decodeBytesAt(args, 64)), bytes(decodeBytesAt(args, 96))])),
  }, { announcer: ANNOUNCER });

  if (log === null) {
    throw new Error('the announcement log does not decode');
  }

  return log;
}

/** The address that a signature made with `key` recovers to, computed without the package's key code. */
function signerOf(key: Uint8Array, digest: Uint8Array): Hex {
  const signature = secp256k1.sign(digest, key, { prehash: false, format: 'recovered' });
  const publicKey = secp256k1.recoverPublicKey(signature, digest, { prehash: false });
  const point = secp256k1.Point.fromBytes(publicKey).toBytes(false);

  return checksumAddress(keccak_256(point.slice(1)).slice(12));
}

describe(`round trips (seed ${SEED}, ${RECEIVERS} receivers per scheme)`, () => {
  it('scheme 3: the recipient detects the payment and its key signs for the address; others never match', () => {
    const random = prng(SEED);
    const trips = Array.from({ length: RECEIVERS }, () => {
      const keys = generateKeys(concatBytes(scalar(random), scalar(random), random(64)));
      const payment = generateStealthAddress(keys.metaAddress, {
        ephemeralSecretKey: scalar(random),
        encapsulationRandomness: random(32),
      });

      return {
        keys,
        payment,
        digest: random(32),
        scanner: bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress)),
        log: announced(encodeAnnounceFor(payment, tokenMetadata(random)), random(20)),
      };
    });

    expect(new Set(trips.map((trip) => trip.payment.stealthAddress)).size).toBe(RECEIVERS);

    trips.forEach(({ keys, payment, digest, scanner, log }, i) => {
      const match = scanAnnouncement(scanner, log);

      expect(match?.stealthAddress, `receiver ${i} detects its payment`).toBe(payment.stealthAddress);
      expect(signerOf(spendKey(keys.masterKey, match!), digest), `receiver ${i} controls the address`).toBe(payment.stealthAddress);

      const other = trips[(i + 1) % RECEIVERS]!;

      expect(scanAnnouncement(other.scanner, log), `receiver ${i + 1} on payment ${i}`).toBeNull();
      // A stranger mostly fails on the view tag. This check has no view tag, so the address decides.
      expect(
        checkStealthAddress(log.stealthAddress, log.ephemeralPubKey, other.keys.trackingKey, decodeMetaAddress(other.keys.metaAddress).spendingPublicKey),
        `receiver ${i + 1} on payment ${i}, without the view tag`,
      ).toBe(false);
    });

    for (let i = 0; i < FULL_SCANS; i++) {
      const found = scanLog(createScannerSet([trips[i]!.scanner]), trips.map((trip) => trip.log));

      expect(found.map((hit) => hit.match.stealthAddress), `receiver ${i} over the whole log`).toEqual([trips[i]!.payment.stealthAddress]);
    }
  }, 120_000);

  it('scheme 1: the same through this package\'s calldata and log code, with the SDK as sender and scanner', () => {
    const random = prng(SEED ^ 1);
    const trips = Array.from({ length: RECEIVERS }, () => {
      const pSpend = scalar(random);
      const pView = scalar(random);
      const PSpend = toHex(publicKeyOf(pSpend));
      const derived = sdk.deriveStealthAddress(sdk.encodeMetaAddress(PSpend, toHex(publicKeyOf(pView))), scalar(random));
      const metadata = tokenMetadata(random);
      const calldata = encodeAnnounceFor({
        stealthAddress: derived.stealthAddress as Hex,
        ephemeralPubKey: fromHex(derived.ephemeralPublicKey),
        viewTag: Number(derived.viewTag),
        schemeId: 1,
      }, metadata, 1);
      const log = announced(calldata, random(20));

      return {
        derived,
        calldata,
        log,
        digest: random(32),
        metadata: toHex(concatBytes(fromHex(derived.viewTag), metadata)),
        keys: { pSpend: toHex(pSpend), pView: toHex(pView), PSpend },
        parsed: {
          schemeId: Number(log.schemeId),
          stealthAddress: log.stealthAddress,
          caller: log.caller,
          ephemeralPublicKey: toHex(log.ephemeralPubKey),
          metadata: toHex(log.metadata),
          viewTag: toHex(log.metadata.slice(0, 1)),
          token: null,
          amount: null,
          blockNumber: null,
          txHash: null,
          logIndex: null,
        },
      };
    });

    expect(new Set(trips.map((trip) => trip.derived.stealthAddress)).size).toBe(RECEIVERS);

    trips.forEach(({ derived, calldata, log, digest, metadata, keys, parsed }, i) => {
      const { stealthAddress, ephemeralPublicKey } = derived;

      expect(calldata, `payment ${i} calldata`).toBe(sdk.encodeAnnounce({ stealthAddress, ephemeralPublicKey, metadata }));
      expect(log.schemeId, `payment ${i} schemeId`).toBe(1n);

      const found = sdk.scanAnnouncements([parsed], keys);

      expect(found.map((hit) => hit.stealthAddress), `receiver ${i} detects its payment`).toEqual([stealthAddress]);
      expect(signerOf(fromHex(found[0]!.stealthPrivateKey), digest), `receiver ${i} controls the address`).toBe(stealthAddress);

      const other = trips[(i + 1) % RECEIVERS]!.keys;

      expect(sdk.scanAnnouncements([parsed], other), `receiver ${i + 1} on payment ${i}`).toEqual([]);
      expect(
        sdk.scanAnnouncement({ pView: other.pView, PSpend: other.PSpend, ephemeralPublicKey }).stealthAddress,
        `receiver ${i + 1} on payment ${i}, without the view tag`,
      ).not.toBe(stealthAddress);
    });

    for (let i = 0; i < FULL_SCANS; i++) {
      const found = sdk.scanAnnouncements(trips.map((trip) => trip.parsed), trips[i]!.keys);

      expect(found.map((hit) => hit.stealthAddress), `receiver ${i} over the whole log`).toEqual([trips[i]!.derived.stealthAddress]);
    }

    // A scheme 3 scanner skips every scheme 1 log.
    const keys = generateKeys(concatBytes(scalar(random), scalar(random), random(64)));
    const scanner = bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress));

    expect(scanLog(createScannerSet([scanner]), trips.map((trip) => trip.log))).toEqual([]);
  }, 120_000);
});
