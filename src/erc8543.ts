import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

import { addressBytes20 } from './abi.ts';
import { assertLength, bigIntToBytes, bytesEqual, bytesToBigInt, concatBytes, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { checksumAddress } from './curve.ts';
import { deriveKeys } from './derive.ts';
import { erc8499AppSecret, erc8499Root, erc8499SubRoot } from './erc8499.ts';
import { StealthError } from './errors.ts';
import type { KeyGenOutput } from './keys.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/**
 * One backup for two things: a 32-byte seed `E` (24 BIP-39 words) that restores both
 *
 * 1. the ERC-8543 post-quantum recovery entry (ML-DSA-44 key, commitment, rotation secrets), derived
 *    exactly as ERC-8543 recommends, so any other ERC-8543 wallet gets the same key from the same
 *    words, and
 * 2. the ERC-8441 scheme 3 stealth keys (ML-KEM-768 + secp256k1), through a separate,
 *    domain-separated master fed to {@link deriveKeys}.
 *
 * The two never share key material: every value is keccak256 over an ABI-encoded tuple whose first
 * word is a different tag hash. Part 2 is this package's convention, not part of either ERC.
 */

/** ERC-8543 registry, the same address on Ethereum, Base, Arbitrum One and OP Mainnet. */
export const ERC8543_REGISTRY = '0x0000000000002128fD14004c9f5EA831e93f2022';
/** Runtime code hash ERC-8543 gives for every chain. Check it before trusting the registry on a chain. */
export const ERC8543_CODE_HASH = '0x7f1f76240688d5064125d2a3601cd0e23e1296ca2703394140729d6929bbc59d';
/** @deprecated ERC-8810 was renumbered to ERC-8543 (ethereum/ERCs PR 2313). Use {@link ERC8543_REGISTRY}. */
export const ERC8810_REGISTRY: typeof ERC8543_REGISTRY = ERC8543_REGISTRY;
/** @deprecated ERC-8810 was renumbered to ERC-8543 (ethereum/ERCs PR 2313). Use {@link ERC8543_CODE_HASH}. */
export const ERC8810_CODE_HASH: typeof ERC8543_CODE_HASH = ERC8543_CODE_HASH;
/** Label ERC-8543 gives for taking `E` from an existing BIP-39 phrase through ERC-8499. */
export const ERC8543_E_LABEL = 'PQRecoveryRegistry/E/v1';
/** EIP-7932 algorithm type of ML-DSA-44 (FIPS 204), assigned by EIP-8051 and listed in ERC-8543. */
export const ALG_ML_DSA_44 = 0xd1;
/** ML-DSA-44 public key length (FIPS 204 encoding, not the expanded verifier form). */
export const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
export const BACKUP_SEED_LENGTH = 32;
export const ROTATION_DELAY = 604_800;
export const MAX_SIGNATURE_LIFETIME = 604_800;

const tag = (label: string): Uint8Array => keccak_256(utf8ToBytes(label));

/** `keccak256("PQRecoveryRegistry/ml-dsa-44/v1")` */
export const ML_DSA_44_KEY_TAG: Hex = toHex(tag('PQRecoveryRegistry/ml-dsa-44/v1'));
/** `keccak256("PQRecoveryRegistry/secret/v1")` */
export const SECRET_TAG: Hex = toHex(tag('PQRecoveryRegistry/secret/v1'));
/** `keccak256("PQRecoveryRegistry/rotation/v1")` */
export const ROTATION_TAG: Hex = toHex(tag('PQRecoveryRegistry/rotation/v1'));
/** `keccak256("PQRecoveryRegistry/seal/v1")` */
export const SEAL_TAG: Hex = toHex(tag('PQRecoveryRegistry/seal/v1'));
/** Not from ERC-8543. Tag of the ERC-8441 scheme 3 master derived from the same seed. */
/**
 * Kept byte for byte from 0.2.0, when the ERC was tracked as ERC-8810. Changing it would change every
 * stealth key restored from an existing backup, so the old number stays inside this one string.
 */
export const STEALTH_MASTER_LABEL = 'erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1';
export const STEALTH_MASTER_TAG: Hex = toHex(tag(STEALTH_MASTER_LABEL));

const REGISTER_TYPE = 'Register(address account,uint8 alg,bytes32 commitment,bytes32 rotationHash,uint256 deadline)';
const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
/** EIP-712 `REGISTER_TYPEHASH` of ERC-8543. */
export const REGISTER_TYPEHASH: Hex = toHex(tag(REGISTER_TYPE));

type Bytes32Like = Uint8Array | Hex;
type AddressLike = string | Uint8Array;

function fromHexOrBytes(value: Bytes32Like): Uint8Array {
  return typeof value === 'string' ? fromHex(value) : value;
}

function word32(value: Bytes32Like, label: string): Uint8Array {
  const bytes = fromHexOrBytes(value);

  assertLength(bytes, 32, label);

  return bytes;
}

const uintWord = (value: bigint | number): Uint8Array => bigIntToBytes(BigInt(value), 32);
const addressWord = (value: AddressLike): Uint8Array => concatBytes(new Uint8Array(12), addressBytes20(value));

function assertAlg(alg: number): void {
  if (!Number.isInteger(alg) || alg < 1 || alg > 255) {
    throw new StealthError('invalid-key', 'alg must be a non-zero EIP-7932 algorithm type (1 to 255)');
  }
}

function assertSeed(seed: Uint8Array): void {
  assertLength(seed, BACKUP_SEED_LENGTH, 'backup seed E');

  if (seed.every((byte) => byte === 0)) {
    throw new StealthError('invalid-key', 'backup seed E must not be zero');
  }
}

// ------------------------------------------------------------------ the 24 words

/** 32 fresh bytes from the platform CSPRNG. Never derive `E` from the account's secp256k1 key. */
export function generateBackupSeed(): Uint8Array {
  return randomBytes(BACKUP_SEED_LENGTH);
}

/** `E` as 24 BIP-39 words (English list): its 256 bits and an 8-bit SHA-256 checksum. */
export function backupSeedToWords(seed: Uint8Array): string {
  assertSeed(seed);

  return entropyToMnemonic(seed, wordlist);
}

/**
 * The 32 bytes the 24 words encode. This is BIP-39 entropy, not the PBKDF2 BIP-39 seed. Throws on
 * any other word count, an unknown word or a bad checksum.
 */
export function wordsToBackupSeed(words: string): Uint8Array {
  const normalized = words.normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' ');

  if (normalized.split(' ').length !== 24 || !validateMnemonic(normalized, wordlist)) {
    throw new StealthError('invalid-key', 'expected 24 valid BIP-39 words (English list) with a correct checksum');
  }

  const seed = mnemonicToEntropy(normalized, wordlist);

  assertSeed(seed);

  return seed;
}

/**
 * `E` from a phrase the wallet already has, with the original formula from the root, as the ERC-8543
 * draft text (ethereum/ERCs PR 2313 at af759c05) writes it: the ERC-8499 application secret for
 * account `0` under the label `PQRecoveryRegistry/E/v1`, taken from the root `R`. This is the same
 * function as `backupSeedFromPhrase`, which is the default again: ERC-8499 is being rebuilt on
 * SLIP-0027 (ethereum-magicians.org/t/30375/47), so `E` changes once more, and until the SLIP-0027
 * vectors are out only two formulas should exist, this one and the final one (johba37 on PR 2313,
 * 16 Dec 2026). The same words restore the account, its committed key and its rotation secrets in any
 * ERC-8543 wallet, with no second backup. Hash functions only (PBKDF2, HKDF-SHA512); nothing passes
 * through BIP-32. Secret.
 */
export function backupSeedFromPhraseLegacy(phrase: string, passphrase = ''): Uint8Array {
  const root = erc8499Root(phrase, passphrase);

  try {
    const seed = erc8499AppSecret(root, ERC8543_E_LABEL, 0, BACKUP_SEED_LENGTH);

    assertSeed(seed);

    return seed;
  } finally {
    root.fill(0);
  }
}

/** Sub-root label for ERC-8543's `E` agreed in ethereum/ERCs PR 2313 (not yet in the ERC-8543 text). */
export const ERC8543_E_SUB_ROOT_LABEL = 'erc-8543/registry';

/**
 * Opt-in, not for new entries: `E` under merged ERC-8499 with sub-roots, `K = sub-root(R,
 * "erc-8543/registry")`, then the application secret for account `0` under `PQRecoveryRegistry/E/v1`
 * from `K`. It was the default of `backupSeedFromPhrase` between PR 25 and this change. Kept so that
 * entries registered with that default can be restored. Gives a different `E` than
 * `backupSeedFromPhrase` for the same phrase. Superseded once the SLIP-0027 vectors for ERC-8543
 * `E` are out. Secret.
 */
export function backupSeedFromPhraseSubRoot(phrase: string, passphrase = ''): Uint8Array {
  const root = erc8499Root(phrase, passphrase);
  const subRoot = erc8499SubRoot(root, ERC8543_E_SUB_ROOT_LABEL);

  try {
    const seed = erc8499AppSecret(subRoot, ERC8543_E_LABEL, 0, BACKUP_SEED_LENGTH);

    assertSeed(seed);

    return seed;
  } finally {
    root.fill(0);
    subRoot.fill(0);
  }
}

// ------------------------------------------------------------------ ERC-8543 values

/** `keccak256(abi.encodePacked(uint8 alg, pk))`. Same as the registry's `commitmentOf(alg, pk)`. */
export function recoveryCommitment(alg: number, publicKey: Uint8Array): Hex {
  assertAlg(alg);

  if (alg === ALG_ML_DSA_44) {
    assertLength(publicKey, ML_DSA_44_PUBLIC_KEY_LENGTH, 'ML-DSA-44 public key');
  }

  return toHex(keccak_256(concatBytes(Uint8Array.of(alg), publicKey)));
}

/**
 * Last 20 bytes of the commitment: the EIP-7932 `keccak(alg || pk)[12:]` address ERC-8543 says the
 * key would control natively. EIP-8051 text currently describes `keccak256(pubkey)[12:]` instead, so
 * treat this as ERC-8543's reading, not settled protocol.
 */
export function recoveryNativeAddress(commitment: Bytes32Like): Hex {
  return checksumAddress(word32(commitment, 'commitment').slice(12));
}

/** ML-DSA-44 seed `xi = keccak256(abi.encode(ML_DSA_44_KEY_TAG, E, account))`. */
export function deriveRecoveryKeySeed(seed: Uint8Array, account: AddressLike): Uint8Array {
  assertSeed(seed);

  return keccak_256(concatBytes(fromHexOrBytes(ML_DSA_44_KEY_TAG), seed, addressWord(account)));
}

export type RecoveryKey = {
  /** `xi`, 32 bytes. Secret. */
  keySeed: Uint8Array;
  /** FIPS 204 ML-DSA-44 public key, 1312 bytes. Stays off chain; only the commitment is published. */
  publicKey: Uint8Array;
  /** FIPS 204 ML-DSA-44 secret key, 2560 bytes. Secret. */
  secretKey: Uint8Array;
  alg: number;
  commitment: Hex;
};

/** `ML-DSA-44.KeyGen_internal(xi)` (FIPS 204 Algorithm 6) and its ERC-8543 commitment under `0xD1`. */
export function deriveRecoveryKey(seed: Uint8Array, account: AddressLike): RecoveryKey {
  const keySeed = deriveRecoveryKeySeed(seed, account);
  const { publicKey, secretKey } = ml_dsa44.keygen(keySeed);

  return { keySeed, publicKey, secretKey, alg: ALG_ML_DSA_44, commitment: recoveryCommitment(ALG_ML_DSA_44, publicKey) };
}

/** `keccak256(abi.encode(SECRET_TAG, E, chainid, account, nonce))`, `nonce` = the entry's rotation count. */
export function deriveRotationSecret(seed: Uint8Array, chainId: bigint | number, account: AddressLike, nonce: number): Uint8Array {
  assertSeed(seed);

  if (!Number.isInteger(nonce) || nonce < 0 || nonce > 0xffffffff) {
    throw new StealthError('invalid-length', 'nonce is a uint32 rotation count');
  }

  const secret = keccak_256(
    concatBytes(fromHexOrBytes(SECRET_TAG), seed, uintWord(chainId), addressWord(account), uintWord(nonce)),
  );

  if (secret.every((byte) => byte === 0)) {
    throw new StealthError('invalid-key', 'zero secret');
  }

  return secret;
}

/** `keccak256(abi.encode(ROTATION_TAG, chainid, registry, account, secret))`, as `rotationHashOf`. */
export function rotationHash(chainId: bigint | number, registry: AddressLike, account: AddressLike, secret: Bytes32Like): Hex {
  return toHex(
    keccak_256(
      concatBytes(
        fromHexOrBytes(ROTATION_TAG),
        uintWord(chainId),
        addressWord(registry),
        addressWord(account),
        word32(secret, 'secret'),
      ),
    ),
  );
}

/** `keccak256(abi.encode(SEAL_TAG, chainid, registry, account, alg, commitment, nextRotationHash, secret))`, as `sealOf`. */
export function sealHash(
  chainId: bigint | number,
  registry: AddressLike,
  account: AddressLike,
  alg: number,
  commitment: Bytes32Like,
  nextRotationHash: Bytes32Like,
  secret: Bytes32Like,
): Hex {
  assertAlg(alg);

  return toHex(
    keccak_256(
      concatBytes(
        fromHexOrBytes(SEAL_TAG),
        uintWord(chainId),
        addressWord(registry),
        addressWord(account),
        uintWord(alg),
        word32(commitment, 'commitment'),
        word32(nextRotationHash, 'nextRotationHash'),
        word32(secret, 'secret'),
      ),
    ),
  );
}

export type RegisterMessage = {
  chainId: bigint | number;
  registry?: AddressLike;
  account: AddressLike;
  alg: number;
  commitment: Bytes32Like;
  rotationHash: Bytes32Like;
  deadline: bigint | number;
};

/** EIP-712 values for `registerFor`: the struct hash, the domain separator and the digest to sign. */
export function registerDigest(message: RegisterMessage): { structHash: Hex; domainSeparator: Hex; digest: Hex } {
  assertAlg(message.alg);

  const registry = message.registry ?? ERC8543_REGISTRY;
  const structHash = keccak_256(
    concatBytes(
      fromHexOrBytes(REGISTER_TYPEHASH),
      addressWord(message.account),
      uintWord(message.alg),
      word32(message.commitment, 'commitment'),
      word32(message.rotationHash, 'rotationHash'),
      uintWord(message.deadline),
    ),
  );
  const domainSeparator = keccak_256(
    concatBytes(
      tag(DOMAIN_TYPE),
      tag('PQRecoveryRegistry'),
      tag('1'),
      uintWord(message.chainId),
      addressWord(registry),
    ),
  );
  const digest = keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), domainSeparator, structHash));

  return { structHash: toHex(structHash), domainSeparator: toHex(domainSeparator), digest: toHex(digest) };
}

/** Calldata for `register(uint8 alg, bytes32 commitment, bytes32 rotationHash)`. Building it sends nothing. */
export function encodeRecoveryRegister(alg: number, commitment: Bytes32Like, rotationHashValue: Bytes32Like): Hex {
  assertAlg(alg);

  const selector = tag('register(uint8,bytes32,bytes32)').slice(0, 4);

  return toHex(
    concatBytes(selector, uintWord(alg), word32(commitment, 'commitment'), word32(rotationHashValue, 'rotationHash')),
  );
}

// ------------------------------------------------------------------ the second use of the same seed

/**
 * ERC-8441 scheme 3 keygen master from the same seed:
 * `keccak256(abi.encode(STEALTH_MASTER_TAG, E, account))`. Not from ERC-8543 or ERC-8441. Its tag
 * differs from every ERC-8543 tag, so the master never equals, and reveals nothing about, the
 * ML-DSA-44 seed or any rotation secret.
 */
export function deriveStealthMaster(seed: Uint8Array, account: AddressLike): Uint8Array {
  assertSeed(seed);

  return keccak_256(concatBytes(fromHexOrBytes(STEALTH_MASTER_TAG), seed, addressWord(account)));
}

export type BackupOptions = {
  /** Chain of the rotation secret. Default 1 (Ethereum mainnet). */
  chainId?: bigint | number;
  /** Entry rotation count the secret is for. Default 0 (first registration). */
  nonce?: number;
  registry?: AddressLike;
  /** First keygen index for {@link deriveKeys}. Default 0. */
  keygenIndex?: number;
  suite?: HybridSuite;
};

export type Backup = {
  account: Hex;
  recovery: RecoveryKey & { chainId: bigint; nonce: number; secret: Uint8Array; rotationHash: Hex };
  stealth: KeyGenOutput & { keygenIndex: number; master: Uint8Array };
};

/**
 * Everything one 24-word backup restores for `account`: the ERC-8543 entry values and the scheme 3
 * key set. Throws if any two derived secrets coincide (a domain-separation failure, never expected).
 */
export function deriveBackup(seed: Uint8Array, account: AddressLike, options: BackupOptions = {}): Backup {
  const chainId = BigInt(options.chainId ?? 1);
  const nonce = options.nonce ?? 0;
  const registry = options.registry ?? ERC8543_REGISTRY;
  const recoveryKey = deriveRecoveryKey(seed, account);
  const secret = deriveRotationSecret(seed, chainId, account, nonce);
  const master = deriveStealthMaster(seed, account);
  const stealth = deriveKeys(master, options.keygenIndex ?? 0, options.suite ?? SCHEME_3);

  const secrets = [
    seed,
    recoveryKey.keySeed,
    secret,
    master,
    stealth.masterKey,
    ...chunks32(stealth.trackingKey),
  ];

  for (let i = 0; i < secrets.length; i++) {
    for (let j = i + 1; j < secrets.length; j++) {
      if (bytesEqual(secrets[i]!, secrets[j]!)) {
        throw new StealthError('key-mismatch', 'two derived secrets coincide: domain separation failed');
      }
    }
  }

  return {
    account: checksumAddress(addressBytes20(account)),
    recovery: { ...recoveryKey, chainId, nonce, secret, rotationHash: rotationHash(chainId, registry, account, secret) },
    stealth: { ...stealth, master },
  };
}

function chunks32(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];

  for (let at = 0; at < bytes.length; at += 32) {
    out.push(bytes.slice(at, at + 32));
  }

  return out;
}

// ------------------------------------------------------------------ reading an entry

/** `IPQRecoveryRegistry.Entry` as `entryOf` returns it and as storage packs it. */
export type RecoveryEntry = {
  commitment: Hex;
  rotationHash: Hex;
  registeredAt: bigint;
  updatedAt: bigint;
  nonce: number;
  alg: number;
  keyAuthorized: boolean;
  contestedAt: bigint;
};

/** Calldata for `entryOf(address)`. A view call: building it sends nothing. */
export function encodeEntryOf(account: AddressLike): Hex {
  return toHex(concatBytes(tag('entryOf(address)').slice(0, 4), addressWord(account)));
}

/** Decodes the 8-word ABI return of `entryOf`. Throws on a short return or a non-canonical word. */
export function decodeEntryOf(returnData: Bytes32Like): RecoveryEntry {
  const data = fromHexOrBytes(returnData);

  if (data.length !== 8 * 32) {
    throw new StealthError('invalid-abi', 'entryOf returns exactly 8 words');
  }

  const word = (i: number): Uint8Array => data.slice(i * 32, i * 32 + 32);
  const uint = (i: number, bits: number): bigint => {
    const value = bytesToBigInt(word(i));

    if (value >> BigInt(bits) !== 0n) {
      throw new StealthError('invalid-abi', `entryOf word ${i} does not fit uint${bits}`);
    }

    return value;
  };

  return {
    commitment: toHex(word(0)),
    rotationHash: toHex(word(1)),
    registeredAt: uint(2, 64),
    updatedAt: uint(3, 64),
    nonce: Number(uint(4, 32)),
    alg: Number(uint(5, 8)),
    keyAuthorized: uint(6, 1) === 1n,
    contestedAt: uint(7, 64),
  };
}

/** Storage slot of an account's entry: `keccak256(abi.encode(account, uint256(0)))`. Fields sit at `base`, `base + 1`, `base + 2`. */
export function entryStorageSlot(account: AddressLike): Hex {
  return toHex(keccak_256(concatBytes(addressWord(account), uintWord(0))));
}

/** Decodes the three storage words at `entryStorageSlot(account)`, with the packing ERC-8543 fixes. */
export function decodeEntryStorage(base: Bytes32Like, plus1: Bytes32Like, plus2: Bytes32Like): RecoveryEntry {
  const packed = bytesToBigInt(word32(plus2, 'slot base + 2'));
  const bits = (from: number, width: number): bigint => (packed >> BigInt(from)) & ((1n << BigInt(width)) - 1n);

  return {
    commitment: toHex(word32(base, 'slot base')),
    rotationHash: toHex(word32(plus1, 'slot base + 1')),
    registeredAt: bits(0, 64),
    updatedAt: bits(64, 64),
    nonce: Number(bits(128, 32)),
    alg: Number(bits(160, 8)),
    keyAuthorized: bits(168, 8) !== 0n,
    contestedAt: bits(176, 64),
  };
}

export type RecoveryEntryCheck = {
  /** An entry exists (`registeredAt != 0`). */
  registered: boolean;
  /** `keccak256(alg || pk) == commitment` and `alg` matches. */
  matchesKey: boolean;
  /** Written by the account's own secp256k1 key, not by code acting for it. */
  keyAuthorized: boolean;
  /** Someone registered a different commitment after it (`contestedAt != 0`). Read from state, never from events. */
  contested: boolean;
  /** Registered at or before `cutoff`, when one is given. */
  beforeCutoff: boolean | undefined;
  /** ERC-8543 Wallets and delegates: warn about an entry the user did not make with their own key. */
  warnings: string[];
};

/**
 * What a wallet should tell the user about the entry for their account, against the key it derived.
 * Records facts only; the recovery policy is the consumer's (fork, account or validator).
 */
export function checkRecoveryEntry(
  entry: RecoveryEntry,
  expected: { alg: number; publicKey: Uint8Array } | { alg: number; commitment: Bytes32Like },
  cutoff?: bigint | number,
): RecoveryEntryCheck {
  const registered = entry.registeredAt !== 0n;
  const commitment = 'publicKey' in expected ? recoveryCommitment(expected.alg, expected.publicKey) : toHex(word32(expected.commitment, 'commitment'));
  const matchesKey = registered && entry.alg === expected.alg && entry.commitment.toLowerCase() === commitment.toLowerCase();
  const warnings: string[] = [];

  if (registered && !entry.keyAuthorized) {
    warnings.push('entry was written by code acting for the account, not by its own key (keyAuthorized = false)');
  }

  if (registered && !matchesKey) {
    warnings.push('entry commits to a different key than this backup derives');
  }

  if (entry.contestedAt !== 0n) {
    warnings.push('entry is contested: a different registration was attempted');
  }

  return {
    registered,
    matchesKey,
    keyAuthorized: entry.keyAuthorized,
    contested: entry.contestedAt !== 0n,
    beforeCutoff: cutoff === undefined ? undefined : registered && entry.registeredAt <= BigInt(cutoff),
    warnings,
  };
}

/**
 * `E` from a phrase the wallet already has. Default: the original formula from the root `R` (same as
 * `backupSeedFromPhraseLegacy`), held until ERC-8499 and ERC-8543 publish their SLIP-0027 vectors.
 * The sub-root formula is opt-in as `backupSeedFromPhraseSubRoot`. The same words restore the
 * account, its committed key and its rotation secrets in any ERC-8543 wallet, with no second backup.
 * Hash functions only (PBKDF2, HKDF-SHA512); nothing passes through BIP-32. Secret.
 */
export function backupSeedFromPhrase(phrase: string, passphrase = ''): Uint8Array {
  return backupSeedFromPhraseLegacy(phrase, passphrase);
}
