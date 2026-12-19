# erc8441-ts

**Check any ERC-8441 post-quantum stealth address implementation against the spec in one command, and use a tested TypeScript one.**

[![CI](https://github.com/siriusthemaster/erc8441-ts/actions/workflows/ci.yml/badge.svg)](https://github.com/siriusthemaster/erc8441-ts/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/erc8441-ts)](https://www.npmjs.com/package/erc8441-ts)
[![conformance](https://img.shields.io/badge/ERC--8441%20conformance-19%2F19-brightgreen)](conformance/README.md)
[![implementations](https://img.shields.io/badge/implementations%20passing-5-blue)](#who-passes)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Independent TypeScript implementation of [ERC-8441](https://eips.ethereum.org/EIPS/eip-8441), ERC-5564 `schemeId` 3: hybrid ML-KEM-768 and secp256k1 stealth addresses. It also has ERC-5564 Announcer and ERC-6538 registry calldata helpers, and a 19-case conformance suite that runs any scheme 3 implementation, in any language.

This is a standalone package. It shares no code with the Rust reference ([pq-stealth-scheme3-public](https://github.com/namnc/pq-stealth-scheme3-public)) or `kohaku-stealth` in [kohaku-rs](https://github.com/ethereum/kohaku-rs). The tests check that this implementation and those fixtures agree.

No independent security review yet. Spending stays on secp256k1, so a quantum attacker can still spend from a stealth address. The scheme protects the announcement layer only (see the ERC).

Maintained by Sirius, an independent ERC-8441 implementer (not an author of the ERC; ERC-8441 is by namnc, Pierre and kassandra.eth).

Dependencies: `@noble/curves`, `@noble/hashes`, `@noble/post-quantum`, and `@scure/bip39` for the 24-word backup. No network calls and no key storage: the host wallet supplies keys and logs.


Every export with its signature, errors and scheme: [docs/API.md](docs/API.md).

Invalid keys, lengths, view tags, derivation indices and suite IDs: [docs/INVALID-INPUT.md](docs/INVALID-INPUT.md).

Upgrade notes for 0.3.0: [docs/RELEASE-0.3.0.md](docs/RELEASE-0.3.0.md).

What scheme 3 protects against a quantum attacker, and what it does not: [docs/PQ-STATUS.md](docs/PQ-STATUS.md).

Every scheme 3 component scored against the 160-bit long-term security level (classical and quantum bits, verdict and mitigation per row): [docs/SECURITY-LEVEL-160.md](docs/SECURITY-LEVEL-160.md). Short status: [docs/SCHEME3-160.md](docs/SCHEME3-160.md). EIP-8141 frame helpers default to the 160-bit leanSPHINCS set (`DEFAULT_PQ_FRAME_SCHEME = 'leansphincs-160'`) and add ML-DSA-65; ML-DSA-44 and the 144-bit leanSPHINCS set need `{ allowBelow160: true }`.

## Verify your implementation in 60 seconds

Needs Node 22.18 or later to run the conformance suite, the benchmark and the scripts (they are TypeScript run directly by Node). The library itself (`dist/`) needs Node 20.19 or later, which is what `engines` in `package.json` says.

```shell
git clone https://github.com/siriusthemaster/erc8441-ts && cd erc8441-ts
npm ci
npm run conformance                    # this package: 19/19 cases pass
```

Then point it at yours. Write four functions (`keygen`, `send`, `scan`, `stealthKey`, every byte string `0x` hex, see [`conformance/adapter.ts`](conformance/adapter.ts)):

```ts
// my-adapter.ts
import type { Erc8441Adapter } from './conformance/adapter.ts';
import * as mine from 'my-scheme3-lib';

export default {
  name: 'my wallet 1.0',
  keygen: (seed) => mine.keygen(seed),                        // Section 2.1, 128-byte seed
  send: (meta, { esk, m }) => mine.send(meta, { esk, m }),    // fixed randomness
  scan: (keys, announcement) => mine.isMine(keys, announcement), // false on any skip, never throws
  stealthKey: (keys, announcement) => mine.oneTimeKey(keys, announcement),
} satisfies Erc8441Adapter;
```

```shell
node conformance/run.ts ./my-adapter.ts                   # TypeScript or JavaScript
node conformance/run.ts --cmd "./my-binary" --name "mine"  # any language: JSON lines on stdin and stdout
node conformance/run.ts ./my-adapter.ts --json report.json # machine-readable report
```

Exit code 0 means every case passes. A failing case names the rule and the vector it comes from (for example `S01 [V3-15]` when a malformed announcement throws instead of being skipped). The 19 cases cover keygen, meta-address validation, end-to-end payments with fixed randomness, and the six kinds of skip; the full list is in [`conformance/README.md`](conformance/README.md).

### Who passes

| Implementation | Language | Result | Runs in its own CI |
| --- | --- | --- | --- |
| [namnc/pq-stealth-scheme3-public](https://github.com/namnc/pq-stealth-scheme3-public) (ERC author reference) | Rust | 19/19 | |
| Kohaku stealth package ([ethereum/kohaku](https://github.com/ethereum/kohaku) packages/stealth, open PR) | TypeScript | 19/19 | |
| [Tacit](https://github.com/z0r0z/tacit) dapp/stealth-pq.js | JavaScript | 19/19 (adapter run) | 15/19 on every push: [tests/erc8441-conformance-payments.test.mjs](https://github.com/z0r0z/tacit/blob/main/tests/erc8441-conformance-payments.test.mjs), frozen payments copied unchanged; K02 to K05 (128-byte seed keygen) do not apply, Tacit derives keys from its PQ ID root |
| [@ephmoney/stealth-receive](https://www.npmjs.com/package/@ephmoney/stealth-receive) `/pq` | TypeScript | 19/19 | yes |
| erc8441-ts (this package) | TypeScript | 19/19 | yes |

Ran your implementation? Open an issue with the `--json` report and it goes in this table, pass or fail. A failure report is just as useful: it either finds a bug in your code or an ambiguity in the spec.

## Quick start

```shell
npm install erc8441-ts
```

```ts
import {
  bindScanner,
  decodeAnnouncementLog,
  decodeMetaAddress,
  deriveKeys,
  encodeAnnounce,
  generateStealthAddress,
  scanAnnouncement,
  spendKey,
} from 'erc8441-ts';

// Recipient: keys from a 32-byte master (HKDF, same derivation as kohaku-stealth).
const me = deriveKeys(master);
// me.metaAddress  1250 B, register with ERC-6538 registerKeys(3, meta)
// me.masterKey    32 B spending key, never leaves the owner
// me.trackingKey  96 B viewing key, may go to a scanning service

// Sender: one-time address and the announcement for it.
const payment = generateStealthAddress(me.metaAddress);
const announceCalldata = encodeAnnounce({
  stealthAddress: payment.stealthAddress,
  ephemeralPubKey: payment.ephemeralPubKey, // epk || ct, 1121 B
  metadata: Uint8Array.of(payment.viewTag),
});
// Send `announceCalldata` to the Announcer, then fund payment.stealthAddress.

// Recipient: scan logs.
const scanner = bindScanner(me.trackingKey, decodeMetaAddress(me.metaAddress));

for (const log of logs) {
  const announcement = decodeAnnouncementLog(log);
  const match = announcement && scanAnnouncement(scanner, announcement);

  if (match) {
    const privateKey = spendKey(me.masterKey, match); // controls match.stealthAddress
  }
}
```

## API

| Function | Side | What it does |
| --- | --- | --- |
| `generateKeys(seed)`, `generateRandomKeys()` | recipient | ERC-8441 section 2.1 from a 128-byte seed, or from the CSPRNG |
| `deriveKeys(master, index?)`, `deriveKeygenSeed` | recipient | HKDF-SHA256 seed derivation, compatible with `kohaku-stealth` |
| `encodeMetaAddress`, `decodeMetaAddress`, `metaAddressToUri`, `parseMetaAddressUri` | both | 1250-byte meta-address with full validation, including the FIPS 203 `ek` check |
| `generateStealthAddress(meta)` | sender | one-time address, `epk \|\| ct`, view tag |
| `createScanner`, `bindScanner` | recipient | cache `ek`, `dk` and keys once. `bindScanner` also checks the tracking key against the meta-address |
| `scanAnnouncement`, `scanAnnouncements` | recipient | section 2.5, with every skip of section 2.7. Matches are deduplicated. A `schemeId` that is NaN, Infinity or a fraction is a skip, not a `RangeError` |
| `checkStealthAddress`, `computeStealthKey` | recipient | the ERC-5564 methods of section 2.8 |
| `spendKey(master, match)` | recipient | one-time key, verified against the matched address |
| `encodeAnnounce`, `encodeAnnounceFor`, `encodeRegisterKeys`, `encodeStealthMetaAddressOf`, `decodeStealthMetaAddressResult` | both | calldata for the canonical Announcer `0x55649E01B5Df198D18D95b5cc5051630cfD45564` and registry `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` |
| `decodeAnnouncementLog(log, { announcer })` | recipient | `Announcement` log to fields. `null` for anything malformed. Pass `announcer` (the Announcer address) with the log's `address` to drop logs from any other contract that emits the same topic |
| `nativeTransferMetadata`, `erc20TransferMetadata` | sender | ERC-5564 token metadata after the view tag |
| `checkCachedMetaAddress(cached, fresh)` | sender | compare a cached meta-address with a fresh ERC-6538 read: `current`, `stale` (with the fresh one), `cleared` or `invalid` |
| `createKeyHistory`, `scanKeyHistory` | recipient | scan every key generation ever registered under one `schemeId`, and flag a payment to an old one as `stale` |
| `backupSeedToWords`, `wordsToBackupSeed`, `generateBackupSeed` | recipient | the 32-byte backup seed `E` as 24 BIP-39 words |
| `deriveBackup(E, account)` | recipient | one backup for two things: the ERC-8543 recovery entry and the scheme 3 keys |
| `deriveRecoveryKey`, `deriveRotationSecret`, `recoveryCommitment`, `rotationHash`, `sealHash`, `registerDigest`, `encodeRecoveryRegister` | recipient | ERC-8543 values and calldata (built only, nothing is sent) |
| `chooseScheme(entries)`, `DEFAULT_SCHEME_ID` | sender | scheme 3 by default from fresh ERC-6538 entries. Falls back to a scheme 1 entry and returns the note `classical-only discovery privacy` |
| `discoveryPrivacy(schemeId)`, `CLASSICAL_ONLY_NOTE` | both | what protects discovery under a scheme (`hybrid` or `classical-only`). `spendingPostQuantum` is always `false` |
| `checkRecipientPoisoning(recipient, getCode)`, `classifyRecipientCode`, `parseDelegation`, `getCodeFromProvider`, `KNOWN_POISONING_DELEGATES` | sender | EIP-7702 address poisoning check: read `eth_getCode` before showing a recipient from history and warn when it delegates (`0xef0100` and delegate) to a known poisoning delegate |
| `paymentTotal`, `cycleTotal`, `eip7976SignatureFloorGas`, leanSPHINCS estimate constants | both | estimates only: unaggregated leanSPHINCS spend calldata-floor gas from qu0b on ethereum/pm#2328, kept apart from measured receipts |

`encodeAnnounce` and `encodeAnnounceFor` refuse what no scanner could find: under schemeId 3 an `ephemeralPubKey` that is not 1121 bytes with a valid compressed `epk`, or empty `metadata`. A truncated `epk || ct` or a missing view tag would make the payment undiscoverable, and a sender only learns that after paying. `encodeAnnounceFor(generated)` builds the call from what `generateStealthAddress` returned, and throws when its `schemeId` argument is not the one the address was generated under.

Metadata is unauthenticated (ERC-8441 Section 3). Anyone can copy a pending announcement, keep the epk, address and view tag, put another amount in the token metadata and land first. `scanLog` keeps every distinct metadata and caller seen for one address in `announcements`, sets `metadataConflict` when they differ, and leaves `metadata` as the first one seen. Take the amount and token from the chain, not from this field.

Errors are `StealthError` with a stable `code`. Malformed announcements are never errors: they are skips. Malformed caller keys always are.

## Scheme 3 by default

New code should pay to and register under scheme 3. `chooseScheme` picks scheme 3 when the recipient has a valid scheme 3 entry and only falls back to scheme 1 with the note `classical-only discovery privacy`. Under both schemes the one-time address is a secp256k1 key, so spending is classical: `discoveryPrivacy(...).spendingPostQuantum` is always `false`.

## EIP-7702 address poisoning

Look-alike accounts that delegate (EIP-7702) to a poisoning contract get planted in transfer histories. Before a wallet shows a recipient from history:

```ts
import { checkRecipientPoisoning, getCodeFromProvider } from 'erc8441-ts';

const check = await checkRecipientPoisoning(recipient, getCodeFromProvider(window.ethereum));
if (check.knownPoisoning) showWarning(check.warning);
```

The initial list has the two delegates from the [Ethereum Magicians report](https://ethereum-magicians.org/t/unlabeled-eip-7702-address-poisoning-infrastructure-26-687-delegated-look-alike-accounts-two-delegates/30651): `0x7bafbC8C81159fDdF5e1b825D7BA88de0007E40a` and `0x0BcbfF74764Ca86325F0A3aCfC3deD47F2e7f9BE`. Pass your own list as the third argument to extend it.

## Measured gas (receipt)

Every number here is `gasUsed` from a transaction receipt, never an estimate. Estimates (leanSPHINCS, EIP-8288) stay in their own sections below. Each row names the commit that recorded it, so a later optimization adds a new row with its own commit and the old row stays as the baseline.

| What | Network | gasUsed | Tx or run | Recorded at |
| --- | --- | ---: | --- | --- |
| `registerKeys(3, meta)`, 1,250 B scheme 3 meta-address | Ethereum mainnet | 964,761 | [0x7ef94d32...29b2](https://etherscan.io/tx/0x7ef94d32ecfad7f082bd962896627b41fbd5b9407c99ab895e50bb7659bb29b2) | [pq-measure a71d6a5](https://github.com/siriusthemaster/pq-measure/commit/a71d6a5) |
| `announce`, scheme 3, view tag only (1,380 B calldata) | anvil fork of mainnet, block 26,557,484 | 69,270 | `measure/samples/sample-fork-mainnet.json` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| `announce`, scheme 1, view tag only (292 B calldata) | same fork | 28,313 | same file | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| `announce`, scheme 3, view tag only | local chain with Sepolia Glamsterdam rules (EIP-8037, EIP-7976) | 103,320 | `measure/samples/sample-local-sepolia-rules.json` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| `announce`, scheme 1, view tag only | same chain | 33,688 | same file | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| SLH-DSA-SHA2-128s `verifyPure` as a plain tx, valid, 32 B context (8,228 B calldata) | local anvil, Prague | 961,224 | `slh/results/anvil-receipts.json` | [pq-measure 2376930](https://github.com/siriusthemaster/pq-measure/commit/2376930) |
| same, 256 B context, rejected on length after 4,993 execution gas | local anvil, Prague | 350,380 | same file | [pq-measure 2376930](https://github.com/siriusthemaster/pq-measure/commit/2376930) |

Scheme 3 premium per payment: 69,270 minus 28,313 is 40,957 on today's mainnet rules and 103,320 minus 33,688 is 69,632 under Glamsterdam, which is 64 x 1,088 for the ML-KEM-768 ciphertext at the EIP-7976 floor.

The last two rows show why a cheap rejection is not cheap on chain: the verifier exits after 4,993 gas, but the transaction still pays the EIP-7623 calldata floor of 21,000 + 10 x (290 + 4 x 8,162) = 350,380.

## Scan cost

Scanning one `schemeId` 3 announcement costs one ECDH and one ML-KEM-768 decapsulation, with no cheaper prefilter. Cache the scanner and reuse it.


## Gas estimates for a later leanSPHINCS spend

ERC-8441 scheme 3 still spends with secp256k1. The figures below are estimates for a later unaggregated leanSPHINCS spend of a stealth output, not measurements from this package, and they do not change `discoveryPrivacy(...).spendingPostQuantum` (still `false`).

Source: [qu0b, 7 December 2026, ethereum/pm#2328](https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327). The comment says that unaggregated, 7,740 B vs 4,660 B leanSPHINCS is about 520k vs 322k calldata floor gas.

That is not the same as "signature about 5.7 kB, 144-bit, 322k gas". The 322k figure in the comment belongs to the 4,660 B set. 5,684 B (about 5.7 kB) is a different one-tree leanSPHINCS set, which the comment does not cite. The comment also does not state a 144-bit security level. Both cited sizes are in the ~128-bit family (the 7,740 B layered set is proved at 127 bits). Constants and the arithmetic live in `src/estimates.ts`.

A 21,000 + 64 x signature-bytes check (EIP-7976 rate plus intrinsic) gives 319,240 and 516,360, which sit next to the rounded 322k and 520k citations. Totals below use the cited rounded floors.

Measured Glamsterdam receipts (announce with metadata, first fund, ECDSA sweep) stay as published: 105,368 + 204,600 + 21,000 = 330,968 per payment, and 4,563,569 + those three steps = 4,894,537 for the four-step cycle.

| Item | Kind | 4,660 B set | 7,740 B set | ECDSA (measured) |
| --- | --- | ---: | ---: | ---: |
| Signature size | estimate (qu0b) | 4,660 B | 7,740 B | 65 B typical |
| Spend / sweep calldata floor | estimate (qu0b) | ~322,000 | ~520,000 | 21,000 |
| Per payment (announce + fund + spend) | measured announce and fund, estimated spend | 631,968 | 829,968 | 330,968 |
| Four-step cycle (register + announce + fund + spend) | measured register, announce and fund, estimated spend | 5,195,537 | 5,393,537 | 4,894,537 |

The cited spend floor is already above the measured 204,600 cost of creating a fresh account, so a leanSPHINCS sweep would be set by the signature floor even if the destination were new. These totals have not been measured on a PQ devnet.

A proposed wording for the ERC-8441 Cost section (Sirius is an implementer, not the author; namnc is the author) is in [`docs/erc-8441-cost-leansphincs.md`](docs/erc-8441-cost-leansphincs.md).

## Where EIP-8288 helps scheme 3

Scheme 3 splits the cost in two.

Discovery is post-quantum today and its cost is calldata: the 1088 byte ML-KEM ciphertext adds 64 x 1088 = 69,632 gas to each announcement at the EIP-7976 calldata floor (measured, see [pq-measure](https://github.com/siriusthemaster/pq-measure)). No fork changes that.

Spending is where the cost is. One-time outputs still spend with secp256k1, and a post-quantum spend path that pays for one signature at a time is large: about 0.80M to 0.89M gas for an SLH-DSA-SHA2-128s verifier and about 1.01M gas for a sweep through a 7702 delegate, against 42.6k for ECDSA (measured on a local fork, [ethresear.ch/t/26353](https://ethresear.ch/t/26353)), and 322k to 520k calldata floor for an unaggregated leanSPHINCS signature (estimates above).

[EIP-8288](https://ethereum-magicians.org/t/eip-8288-frame-type-for-pq-sig-and-stark-aggregation/28723) moves verification of signatures and proofs off the per-signature path. The proposal to ship it first with leanPCS is what could make a post-quantum spend or recovery path for stealth outputs affordable enough for a wallet to offer. This package does not implement or measure 8288, and every figure above is before it. Until it ships, treat a post-quantum spend of a scheme 3 output as a rescue path, not an everyday one.

## ML-DSA-44 proof frames for EIP-8141 (experimental)

Draft EIP "ML-DSA-44 Protocol Verifier" (ethereum/EIPs PR 12902) adds a native EIP-8141 verifier at the provisional devnet address `0x81a4`. A proof frame carries claim key `keccak256(pk)` and proof `pk (1312 B) || sig (2420 B)`, 3732 bytes.

```ts
import { buildMldsa44FrameProof, encodeMldsa44VerifierInput, mldsa44VerifierModel } from 'erc8441-ts';
const { key, proof } = buildMldsa44FrameProof(pk, sig); // throws invalid-length unless 1312 + 2420
mldsa44VerifierModel(encodeMldsa44VerifierInput(key, msg32, proof)); // off-chain model of mldsa44_verifier
```

The same claim key rule covers leanSPHINCS, merged into EIP-8141 in ethereum/EIPs PR 12912 (`LEANSPHINCS_VERIFIER` at provisional `0x81a3`, `pk` 36 B, signature 5646 B, the frame `msg` signed with 4 zero bytes appended). `pqClaimKey(scheme, pk)` checks the public key length for the scheme and returns the full 32-byte `keccak256(pk)`; `buildPqFrameProof`, `parsePqFrameProof` and `encodePqVerifierInput` work for both, and `encodePqVerifierInput` refuses a key that is not `keccak256(pk)` of the proof. This package has no leanSPHINCS signer or verifier, only the byte layout.

Experimental: the EIP is a draft with gas TBD and is on no network. The ERC-8543 recovery key is also ML-DSA-44, but note its registry commitment is `keccak256(alg || pk)`, while the EIP-8141 claim key is `keccak256(pk)`. ERC-8441 one-time addresses are still secp256k1, so the spend path is not post-quantum yet.

## Deployments

This package deploys no contracts of its own. It builds calldata for, and reads, the singletons below. Same address on every chain listed. One row per contract, each with its verified code on the block explorer and its source on Sourcify. Checked on 12 Dec 2026 against the Sourcify v2 API, the Etherscan v2 `getsourcecode` API and `eth_getCode`; "not confirmed" means the explorer API gave no answer for that chain on our plan; the code is present there by `eth_getCode` and Sourcify has an exact match.

| Network | Contract | Address | Explorer | Sourcify |
| --- | --- | --- | --- | --- |
| Ethereum | ERC-5564 Announcer | `0x55649E01B5Df198D18D95b5cc5051630cfD45564` | [Etherscan](https://etherscan.io/address/0x55649E01B5Df198D18D95b5cc5051630cfD45564#code) verified | [Sourcify](https://repo.sourcify.dev/1/0x55649E01B5Df198D18D95b5cc5051630cfD45564) match |
| Ethereum | ERC-6538 Registry | `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` | [Etherscan](https://etherscan.io/address/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538#code) verified | [Sourcify](https://repo.sourcify.dev/1/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538) match |
| Ethereum | ERC-8543 PQRecoveryRegistry | `0x0000000000002128fD14004c9f5EA831e93f2022` | [Etherscan](https://etherscan.io/address/0x0000000000002128fD14004c9f5EA831e93f2022#code) verified | [Sourcify](https://repo.sourcify.dev/1/0x0000000000002128fD14004c9f5EA831e93f2022) exact match |
| Sepolia | ERC-5564 Announcer | `0x55649E01B5Df198D18D95b5cc5051630cfD45564` | [Etherscan](https://sepolia.etherscan.io/address/0x55649E01B5Df198D18D95b5cc5051630cfD45564#code) verified | [Sourcify](https://repo.sourcify.dev/11155111/0x55649E01B5Df198D18D95b5cc5051630cfD45564) match |
| Sepolia | ERC-6538 Registry | `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` | [Etherscan](https://sepolia.etherscan.io/address/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538#code) verified | [Sourcify](https://repo.sourcify.dev/11155111/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538) match |
| Base | ERC-5564 Announcer | `0x55649E01B5Df198D18D95b5cc5051630cfD45564` | [Basescan](https://basescan.org/address/0x55649E01B5Df198D18D95b5cc5051630cfD45564#code) verified | [Sourcify](https://repo.sourcify.dev/8453/0x55649E01B5Df198D18D95b5cc5051630cfD45564) match |
| Base | ERC-6538 Registry | `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` | [Basescan](https://basescan.org/address/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538#code) verified | [Sourcify](https://repo.sourcify.dev/8453/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538) match |
| Base | ERC-8543 PQRecoveryRegistry | `0x0000000000002128fD14004c9f5EA831e93f2022` | [Basescan](https://basescan.org/address/0x0000000000002128fD14004c9f5EA831e93f2022#code) not confirmed | [Sourcify](https://repo.sourcify.dev/8453/0x0000000000002128fD14004c9f5EA831e93f2022) exact match |
| Arbitrum One | ERC-5564 Announcer | `0x55649E01B5Df198D18D95b5cc5051630cfD45564` | [Arbiscan](https://arbiscan.io/address/0x55649E01B5Df198D18D95b5cc5051630cfD45564#code) verified | [Sourcify](https://repo.sourcify.dev/42161/0x55649E01B5Df198D18D95b5cc5051630cfD45564) match |
| Arbitrum One | ERC-6538 Registry | `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` | [Arbiscan](https://arbiscan.io/address/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538#code) verified | [Sourcify](https://repo.sourcify.dev/42161/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538) match |
| Arbitrum One | ERC-8543 PQRecoveryRegistry | `0x0000000000002128fD14004c9f5EA831e93f2022` | [Arbiscan](https://arbiscan.io/address/0x0000000000002128fD14004c9f5EA831e93f2022#code) verified | [Sourcify](https://repo.sourcify.dev/42161/0x0000000000002128fD14004c9f5EA831e93f2022) exact match |
| OP Mainnet | ERC-5564 Announcer | `0x55649E01B5Df198D18D95b5cc5051630cfD45564` | [OP Etherscan](https://optimistic.etherscan.io/address/0x55649E01B5Df198D18D95b5cc5051630cfD45564#code) verified | [Sourcify](https://repo.sourcify.dev/10/0x55649E01B5Df198D18D95b5cc5051630cfD45564) match |
| OP Mainnet | ERC-6538 Registry | `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` | [OP Etherscan](https://optimistic.etherscan.io/address/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538#code) verified | [Sourcify](https://repo.sourcify.dev/10/0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538) match |
| OP Mainnet | ERC-8543 PQRecoveryRegistry | `0x0000000000002128fD14004c9f5EA831e93f2022` | [OP Etherscan](https://optimistic.etherscan.io/address/0x0000000000002128fD14004c9f5EA831e93f2022#code) verified | [Sourcify](https://repo.sourcify.dev/10/0x0000000000002128fD14004c9f5EA831e93f2022) exact match |

ERC-8543 has no deployment on Sepolia (no code at the address, checked 12 Dec 2026). Check the runtime code hash `ERC8543_CODE_HASH` before trusting the registry on any chain: `node scripts/check-erc8543-mainnet.ts`.

## Conformance suite

`conformance/` runs any ERC-8441 scheme 3 implementation, in any language, through 19 cases built from the official Section 2 vectors plus frozen end-to-end payments: `npm run conformance`, or `node conformance/run.ts ./your-adapter.ts`, or `--cmd` for a program that speaks JSON lines. The ERC author's Rust reference, Kohaku's TypeScript package, Tacit's dapp/stealth-pq.js, @ephmoney/stealth-receive `/pq` and this package all pass 19/19, and Tacit runs the 15 cases that apply to it in its own CI on every push (see [Who passes](#who-passes)). See [`conformance/README.md`](conformance/README.md).

## Spec-trace vectors (for Lean / FV)

`conformance/spec-trace/` has every intermediate value of keygen, send, scan and the one-time key as ordered steps, for schemeId 3 (41 vectors), ERC-5564 schemeId 1 (14) and a DRAFT ML-KEM-1024 suite (13, not in ERC-8441), with a JSON Schema and reference op semantics. See [conformance/spec-trace/README.md](conformance/spec-trace/README.md).

## Soundness notes

[`SOUNDNESS.md`](SOUNDNESS.md) lists the 11 invariants of scheme 3 this package keeps, what each rests on, the test that fails if it breaks (`npx vitest run tests/soundness.test.ts`), and what is out of scope (spending is still ECDSA, no external audit).

## Tests

```shell
npm test
```

Also available: `npm run typecheck`, `npm run lint`, and `npm run build`.

No network and no secrets. The suite is 556 passed and 1 skipped across 41 files. Each file maps to the vectors it runs:

| Test file | Vectors |
| --- | --- |
| `tests/offset.test.ts` | `section-1.json`: all 6 official section 1 rows (V1-01, V1-02, V1-03, V1-04, V1-05, V1-07) |
| `tests/keys.test.ts` | `section-2.json`: official keygen and meta-address rows (V3-01, V3-02, V3-02a, V3-03, V3-09, V3-10, V3-11, V3-12, V3-19) |
| `tests/combiner.test.ts` | `section-2.json`: official combiner rows (V3-04, V3-05, V3-06, V3-06a, V3-06b, V3-07) |
| `tests/sender.test.ts` | `section-2.json`: official stealth-address and sender rows (V3-08, V3-13, V3-16). `ml-kem-768-acvp.json`: encapsulation key and randomness for the sender path |
| `tests/scanner.test.ts` | `section-2.json`: official scan and skip rows (V3-08a, V3-14, V3-15, V3-17, V3-18). `ml-kem-768-acvp.json`: decapsulation keys for those cases. `kohaku-rs-payment.json`: meta-address, scan, and spend key |
| `tests/kem.test.ts` | `ml-kem-768-acvp.json`: all vendored NIST ACVP ML-KEM-768 cases (3 keyGen, 3 encapsulation, 10 decapsulation, 10 encapsulationKeyCheck) |
| `tests/contracts.test.ts` | `abi-oracle.json`: calldata and log encoding against an independent viem encoder. `kohaku-rs-payment.json`: the announce, register, and log fixtures |
| `tests/derive.test.ts` | none in `tests/vectors/`. Inline Rust golden values from `namnc/pq-stealth-scheme3-public` for the HKDF keygen seed |
| `tests/retired-suite.test.ts` | `retired-suite.json`: a deterministic late schemeId 3 payment after the ERC-6538 entry is cleared, plus an in-memory registry flow |
| `tests/stale-meta.test.ts` | `stale-meta.json`: a key rotation inside schemeId 3, the stale cache flagged by the registry check, and a deterministic payment to the old meta-address found and flagged by the key history |
| `tests/erc8543.test.ts` | `erc8543-backup.json`: every ERC-8543 test case (tags, commitment, rotation hash, seal, EIP-712 digest and signature, the 24-word seed vector with its ML-DSA-44 key), plus the pinned scheme 3 keys from the same seed |
| `tests/differential.test.ts` | none fixed. 1000 fast-check runs at seed 20261206 against the MetaMask Snap's scheme 3 path and a from-the-ERC oracle; a mismatch prints a new vector |
| `tests/roundtrip.property.test.ts` | none fixed. Seeded round trips (seed 20261216), 200 random receivers each for scheme 3 and scheme 1: the recipient detects the payment, its one-time key signs for the stealth address, and others never match. Scheme 1 derivation and scanning come from `@ephmoney/stealth-receive` |
| `tests/agility.test.ts` | none in `tests/vectors/`. Live construction of the pluggable KEM interface, suite registration, and an end-to-end swap to ML-KEM-1024 (not part of ERC-8441) |
| `tests/differential.scheme3.test.ts` | none fixed. 2000 seeded cases (seed 20261216) through the conformance adapter interface against the spec oracle in `tests/oracle/`: keys, stealth address, view tag, one-time key and scan verdicts for the payment, a changed copy and a stranger. `DIFFERENTIAL_ADAPTER` adds any conformance adapter as a second reference |
| `tests/coverage.test.ts` | `section-1.json` and `section-2.json`: fails if any official vector row is not exercised by name (29 of 29) |
| `tests/poisoning.test.ts` | `poisoning.json`: 8 EIP-7702 code cases (P-01 to P-08: plain EOA, both listed delegates, an unlisted delegate, contract code, short, long and wrong-version designators), plus an EIP-1193 `eth_getCode` mock |
| `tests/external-review.test.ts` | none in `tests/vectors/`. One describe per point of the 14 December 2026 external review by SergeevDmitry: announce calldata checks, metadata and caller per address, broken hybrid entries, `esk` by rejection sampling, `schemeId` from JSON, the MUSTs of Section 2.8, confirmed depth, and a zero stealth key. Also the follow-ups: metadata passed as a Node Buffer, 2,000 random repeats in `scanLog`, and `encodeAnnounceFor` with another `schemeId` |
| `tests/privacy.test.ts` | none in `tests/vectors/`. Scheme 3 default, scheme 1 fallback with the `classical-only discovery privacy` note, and no PQ spending claim |
| `tests/backup-check.test.ts` | none in `tests/vectors/`. The backup check record: swapped meta-address, commitment, account or index, unknown version or `schemeId`, and the text form round trip |
| `tests/conformance.test.ts` | none in `tests/vectors/`. All 19 `conformance/` cases against this package (`conformance/generated.json`), plus deliberately broken adapters the suite must catch |
| `tests/known-answers.test.ts` | `scheme3-known-answers.json`: all 12 scheme 3 known-answer vectors, replayed and regenerated byte for byte; changing an expected value must fail |
| `tests/spec-trace.test.ts` | `conformance/spec-trace/` (`scheme1.json`, `scheme3.json`, `mlkem1024-draft.json`): every step replayed and checked against the schema, with positives compared to independent implementations. `section-2.json`: the official V3-09 keygen |
| `tests/spec-coverage.test.ts` | `section-2.json`: keys and inputs for the edge cases behind `docs/SPEC-COVERAGE.md` (scalar and length edges, other SEC1 forms, unknown `schemeId`, a forced `H(ss)` failure, implicit rejection with a forged view tag). Also checks that every test the document cites exists |
| `tests/vector-generator-complete.test.ts` | `scheme3-known-answers.json`, `conformance/generated.json` and the spec-trace files, with parts removed: the generators must refuse incomplete output |
| `tests/receiver.test.ts` | `section-2.json` and `ml-kem-768-acvp.json`: one fixed payment (V3-04 `esk`, ACVP `m`) among random ones, through the `createReceiver` handle and its `close()` |
| `tests/selection-downgrade.test.ts` | none in `tests/vectors/`. `selectSuite` never drops to schemeId 1 silently, and `scanWithCursors` keeps one cursor per schemeId |
| `tests/soundness.test.ts` | `section-2.json` keys: one describe per invariant of `SOUNDNESS.md` (S1 to S11) |
| `tests/hash-length.test.ts` | none in `tests/vectors/`. Hash input sizes behind `docs/view-tag-hash-length.md` |
| `tests/security-level-160.test.ts` | none in `tests/vectors/`. The parameter table in `docs/SECURITY-LEVEL-160.md` against the constants in the code |
| `tests/erc8499.test.ts` | `erc8499-merged.json`: application secrets under the sub-root `slip44:60`, and the ERC's reject list. `erc8499.json` and `erc8543-backup.json`: the legacy derivation and the ERC-8543 backup seed |
| `tests/erc8499-master.test.ts` | none in `tests/vectors/`. Inline ERC-8499 test cases as merged in ERCs PR 2370: sub-root, fingerprint, stateless seeds, application secrets and four SLH-DSA key types |
| `tests/erc8499-subroots.test.ts` | `erc8499-merged.json`: every merged sub-root vector, including `slip44:0`, a nested sub-root and the SLH-DSA public keys, plus rejected labels |
| `tests/eip8141.test.ts` | `ml-dsa-44-sigver-acvp.json`: 15 NIST ACVP ML-DSA-44 sigVer cases through the EIP-8141 proof frame and verifier model (experimental) |
| `tests/eip8141-claimkey.test.ts` | none in `tests/vectors/`. The `keccak256(pk)` claim key rule and frame layout for ML-DSA-44 and leanSPHINCS, with placeholder leanSPHINCS bytes |
| `tests/pq-160.test.ts` | none in `tests/vectors/`. 160-bit defaults for EIP-8141 proof frames, the opt-in for smaller sets, and an ML-DSA-65 sign and verify round trip |
| `tests/leansphincs-40-profile.test.ts` | none in `tests/vectors/`. The opt-in 40-byte leanSPHINCS profile and variable-length claims (EIPs PRs 12930, 12931, 12932) |
| `tests/verifier-pin.test.ts` | none in `tests/vectors/`. Verifier pinning by address, code hash and parameter set against mocked RPC answers, with ML-DSA-44 known answers generated in the test |
| `tests/estimates.test.ts` | none in `tests/vectors/`. The cited leanSPHINCS gas floors, the EIP-7976 check and the recomputed totals |
| `tests/invalid-input.test.ts` | `invalid-input.json`: 74 deterministic negative vectors for malformed keys, wrong lengths, invalid view tags, out-of-range derivation indices and invalid suite IDs |
| `tests/key-validation.test.ts` | `section-2.json` V3-01 seed: meta-address, scanner and spend paths reject bad tags, points off the curve, a failing encapsulation key, and wrong lengths |

`tests/vectors/` holds copies. `section-*.json` come from `ethereum/ERCs` `assets/erc-8441/vectors` (CC0). `invalid-input.json` is generated from V3-09 and known-answer KA-A0. `ml-kem-768-acvp.json` is the subset of NIST ACVP-Server data vendored by the Rust reference's `vectors/tier1`. `retired-suite.json` pins a deterministic late schemeId 3 payment. `stale-meta.json` pins a payment to a rotated-away meta-address. `poisoning.json` pins EIP-7702 code cases for the two delegates from the Ethereum Magicians report. `erc8543-backup.json` copies the ERC-8543 test cases from `ethereum/ERCs` PR 2313 (CC0) and adds this package's scheme 3 outputs for the same seed.

## KEM agility

The KEM sits behind a small interface, so ML-KEM-768 is one backend, not a hard-coded primitive.

```ts
interface Kem {
  name: string;                 // 'ML-KEM-768', informational
  hpkeKemId: number;            // IANA HPKE KEM id, 0x0041 for ML-KEM-768, informational
  seedLength: number;           // 64, held in the tracking key
  encapsulationKeyLength: number;
  decapsulationKeyLength: number;
  ciphertextLength: number;
  sharedSecretLength: number;   // must be 32 for the combiner
  encapsulationRandomnessLength: number;
  isValidEncapsulationKey(ek): boolean;
  keygen(seed): { ek, dk };
  encapsulate(ek, randomness?): { ct, ss };
  decapsulate(ct, dk): ss;      // implicit rejection, never throws on a well-formed ct
}
```

A `HybridSuite` binds one backend to one ERC-5564 `schemeId`, a keygen name and a combiner domain separator, and derives every wire length from the backend. `SCHEME_3` is ERC-8441 as written (ML-KEM-768, `pq-stealth/hybrid-payment/v1`, 1250-byte meta-address, 1121-byte `ephemeralPubKey`) and is the default everywhere, so the existing API and all official vectors are unchanged.

The `schemeId` is the KEM identifier on the wire. It is already in every `Announcement` log and keys every ERC-6538 entry, so a swap needs no in-band KEM byte and no contract change: a new KEM is a new `schemeId`, a new domain separator and new vectors. `registerSuite` refuses to replace a registered `schemeId` or reuse a domain separator, so old announcements keep their derivation rules.

```ts
import { defineSuite, registerSuite, ML_KEM_1024, deriveKeys, generateStealthAddress, bindScanner, decodeMetaAddress } from 'erc8441-ts';

const suite = registerSuite(defineSuite({
  schemeId: 0xfff1,             // test-only id, not registered in ERC-5564
  name: 'experimental (direct KEM, hybrid, ML-KEM-1024)',
  kem: ML_KEM_1024,
  combinerDomain: 'pq-stealth/hybrid-payment/v1/ML-KEM-1024',
}));

const me = deriveKeys(master, 0, suite);                         // 1634-byte meta-address
const pay = generateStealthAddress(me.metaAddress, undefined, suite); // 1601-byte ephemeralPubKey
const scanner = bindScanner(me.trackingKey, decodeMetaAddress(me.metaAddress, suite), suite);
```

`ML_KEM_1024` ships only to prove the swap end to end in `tests/agility.test.ts`. It is not part of ERC-8441.

## Retiring a suite

A recipient retires a suite by clearing its ERC-6538 entry (`encodeRegisterKeys(new Uint8Array(0), schemeId)`). That stops senders who read the registry, not wallets that cached the old meta-address, so a payment can still arrive under the retired suite.

- `selectSuite(entries, preference)`: sender side. Takes a fresh registry read and the sender's preference order, and returns the first suite with a non-empty, valid entry. A cleared suite is never chosen. A malformed entry is skipped.
- `createScannerSet(scanners)` and `scanLog(set, announcements)`: recipient side. Each announcement is processed under the scanner for the `schemeId` it carries. There is no remove-on-retire: keep the scanner of every suite you ever registered, so late payments to a retired suite are still found. Matches carry `schemeId` and `metadata`, so the token metadata is available.

`tests/retired-suite.test.ts` runs the whole flow against an in-memory ERC-6538 model built from real calldata, and `tests/vectors/retired-suite.json` pins a deterministic late schemeId 3 payment.

## No downgrade to schemeId 1

A sender picks the recipient's schemeId from a fresh ERC-6538 read. If a hybrid entry is present but cannot be used (cleared mid-read, wrong length, wrong encoding) and a schemeId 1 entry is also present, quietly paying under schemeId 1 would hand discovery of that payment to classical cryptography only. Anyone who can break or tamper with the hybrid entry could then force every payment onto the weaker scheme without the sender or recipient noticing.

`selectSuite` therefore follows one rule (the pattern from [z0r0z/tacit PR 263](https://github.com/z0r0z/tacit/pull/263)):

1. Walk the sender's preference list of hybrid suites. Skipping one hybrid suite for the next is allowed: an empty entry or a malformed one is passed over.
2. The first hybrid suite with a valid entry wins.
3. If the recipient published a hybrid entry and none of them is valid, `selectSuite` throws `downgrade-refused` instead of returning the schemeId 1 entry, or `invalid-meta-address` when there is no usable schemeId 1 entry either. A non-empty hybrid entry that fails decoding counts as registered, so a wallet can say that the entry is broken instead of that the recipient has no stealth address.
4. schemeId 1 is returned only when the caller passes `{ allowClassicalFallback: true }`. The wallet should then show the payment as "classical-only discovery privacy".
5. A recipient with no hybrid entry (absent or empty) and no opt-in gets `null`: the sender decides, the library never downgrades on its own.

```ts
import { selectSuite, CLASSICAL_SCHEME_ID } from 'erc8441-ts';

const choice = selectSuite(entries);                       // hybrid only, throws downgrade-refused on a broken hybrid entry
const any = selectSuite(entries, undefined, { allowClassicalFallback: true });
if (any?.suite === null && any.schemeId === CLASSICAL_SCHEME_ID) {
  // explicit, labelled schemeId 1 payment
}
```

Recipient side, `scanWithCursors(set, cursors, read)` keeps one block cursor per schemeId. A failed read or a throwing scanner for one scheme keeps that scheme's cursor where it was and reports it in `errors`, while the other schemes advance, so a retry never skips announcements and a broken scheme 1 reader never stalls scheme 3.

The cursor moves to `toBlock + 1` whatever the reader returns. A reader that goes up to the chain head can lose an announcement to a reorg: if it lands in a replacement block below the cursor it is never scanned. Make the reader stop at a confirmed depth, for example `toBlock: confirmedHead(head, confirmations)`, or at the finalized block.

This rule is proposed for ERC-8441 Section 2.3 (sender choice of schemeId); see the discussion on [Ethereum Magicians](https://ethereum-magicians.org/t/erc-8441-hybrid-post-quantum-stealth-address-scheme/29923).

## Stale cached meta-address

A recipient can also rotate keys without leaving schemeId 3: derive the next `keygenIndex` and register it again with `registerKeys(3, meta)`. A sender that cached the old meta-address keeps paying keys the recipient's current scanner no longer covers.

- Sender: `checkCachedMetaAddress(cached, freshRegistryRead)` before paying. `stale` comes back with the fresh meta-address to pay instead. `cleared` and `invalid` mean do not pay under schemeId 3.
- Recipient: `createKeyHistory(generations, current)` and `scanKeyHistory(history, announcements)`. Every generation stays in the history, so a payment made from a stale cache is still found, comes back with `stale: true` and its generation, and opens with that generation's master key.

## One backup for two things (ERC-8543)

ERC-8543 was tracked as ERC-8810 until z0r0z renumbered it in [ethereum/ERCs PR 2313](https://github.com/ethereum/ERCs/pull/2313). `ERC8810_REGISTRY` and `ERC8810_CODE_HASH` still work as deprecated aliases. The label of the scheme 3 master keeps its old bytes, so a backup made with 0.2.0 restores the same stealth keys.

[ERC-8543](https://ethereum-magicians.org/t/erc-8810-post-quantum-recovery-registry/30626) lets an account commit early to a post-quantum key in a registry at `0x0000000000002128fD14004c9f5EA831e93f2022` (Ethereum, Base, Arbitrum One, OP Mainnet). `deriveBackup(E, account)` turns one 32-byte seed `E`, written as 24 BIP-39 words, into both:

1. the ERC-8543 entry, exactly as the ERC recommends: `xi = keccak256(abi.encode(keccak256("PQRecoveryRegistry/ml-dsa-44/v1"), E, account))`, the ML-DSA-44 key from `ML-DSA.KeyGen_internal(xi)` (FIPS 204), `commitment = keccak256(0xD1 || pk)`, and the rotation secret and rotation hash for the entry's nonce;
2. the ERC-8441 scheme 3 keys, from `master = keccak256(abi.encode(keccak256("erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1"), E, account))` fed to `deriveKeys`. This part is this package's convention, not part of either ERC.

Every value is keccak256 over an ABI tuple that starts with a different tag hash, so the recovery key, the rotation secrets and the stealth keys never share bytes, and knowing one reveals nothing about another. `deriveBackup` also refuses outright if any two derived secrets coincide.

`0xD1` is the EIP-7932 algorithm type EIP-8051 assigns to ML-DSA (FIPS 204), and the one ERC-8543 lists for ML-DSA-44. The tests reproduce the ERC's seed vector byte for byte: `E = 0x68a7...ce7c` and account `0xf39F...2266` give the ML-DSA-44 seed `0x19da5e0c...de04`, `commitment = 0xc251c642014d96a4e928a3df1daa6fe84bb3809946e8356133303f16876a270e` and `rotationHash = 0x2806ebe5...3c4e`. `node scripts/check-erc8543-mainnet.ts` compares the same values with the deployed registry's `commitmentOf`, `rotationHashOf`, `sealOf` and `domainSeparator`, and its code hash, using `eth_call` only. Nothing in this package signs or sends a transaction.

```ts
import { generateBackupSeed, backupSeedToWords, deriveBackup, encodeRecoveryRegister } from 'erc8441-ts';

const E = generateBackupSeed();
const words = backupSeedToWords(E);          // write these down, offline
const b = deriveBackup(E, account);
b.stealth.metaAddress                        // register with ERC-6538 registerKeys(3, meta)
encodeRecoveryRegister(b.recovery.alg, b.recovery.commitment, b.recovery.rotationHash); // ERC-8543 register calldata
```


#### Backup check record (checksum over the public meta-address)

The 24 words only carry the BIP-39 checksum over `E`, which catches a mistyped word but not a backup restored against the wrong public data. `createBackupCheck(E, account)` returns a record with no secret in it, to keep next to the words: format version, `schemeId`, account, keygen index, the public meta-address and the ERC-8543 commitment the words must restore, and `checksum = keccak256(abi.encode(keccak256("erc8441-ts/backup-check/v1"), version, schemeId, account, keygenIndex, keccak256(metaAddress), commitment))`.

`verifyBackupCheck(record, E)` refuses, in this order: an unknown version or `schemeId` (`unsupported-backup`, never a guess), a record whose meta-address, commitment, account or index was swapped (`backup-checksum`), and words that do not restore the recorded meta-address and commitment (`key-mismatch`). `assertMetaAddressMatchesBackup(record, meta)` applies the same check to a meta-address read from the registry or a cache. Same idea as [ERC-8519 PR 2364](https://github.com/ethereum/ERCs/pull/2364) (checksum over the public key, refuse an unknown scheme). The record is this package's convention, not part of ERC-8441 or ERC-8543. Tests: `tests/backup-check.test.ts`.

## E from a phrase the wallet already has (ERC-8499)

A wallet that already has a BIP-39 phrase does not need a second backup.

- `backupSeedFromPhrase(phrase, passphrase?)` returns the default `E` under merged ERC-8499: the application secret for account `0` under the label `PQRecoveryRegistry/E/v1`, taken from the sub-root `erc-8543/registry` (agreed in ethereum/ERCs PR 2313, provisional until ERC-8543 names it). The phrase `abandon` x23 `art` with an empty passphrase gives `E = 0x0e96084b...a848`. `backupSeedFromPhraseSubRoot` is the same function under its earlier name.
- `backupSeedFromPhraseLegacy` is the opt-in legacy path: the same label taken from the root `R`, as the [ERC-8543](https://github.com/ethereum/ERCs/pull/2313) draft text still writes it and as merged [ERC-8499](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8499.md) no longer allows. Only to restore registrations made against that draft. The same phrase gives `E = 0x0ae173a0...c678`.
- Earlier versions of this package returned the root `E` from `backupSeedFromPhrase`. A caller that relied on that must switch to `backupSeedFromPhraseLegacy`.

Merged ERC-8499 (ethereum/ERCs PR 2370) derives every seed and secret from a **sub-root**, never from `R` directly. See `docs/ERC-8499-SUBROOTS.md`. `tests/erc8499-subroots.test.ts` runs every merged vector, including the fingerprint `aa1ad82d` for `slip44:60`.

```ts
const E = backupSeedFromPhrase(phrase);   // sub-root erc-8543/registry; same words restore the entry and the stealth keys
const b = deriveBackup(E, account);
```

`encodeEntryOf`, `decodeEntryOf`, `entryStorageSlot`, `decodeEntryStorage` and `checkRecoveryEntry` read an entry back (by `eth_call` or straight from storage, with the bit packing the ERC fixes) and give the warnings ERC-8543 asks wallets to show: an entry written by code with `keyAuthorized = false`, a contested entry, or an entry for a different key.
## Differential fuzz

`tests/differential.test.ts` runs three implementations on the same random inputs and requires byte-equal answers: this package, the MetaMask Snap's scheme 3 path (`tests/snap/`, copied from `eph-private-receive-snap` at `3c3fbcd`, running on the Snap's exact SDK pin `@ephmoney/stealth-receive` 0.2.0 with `@noble` 1.x), and a naive oracle written straight from the ERC text (`tests/oracle/`). Each run compares the meta-address of two key generations, the stealth address, the view tag, `epk || ct`, the announce calldata, and the scan result under the paid keys, the rotated keys and a stranger's keys, with random corruption of `ct`, `epk`, the view tag or the address. It also checks the stale cached meta-address case in every leg.

The SDK's scheme 3 module is itself vendored from this package, so the oracle is the independent leg. The Snap leg catches drift in the Snap's own decoding, wrapper and library versions.

```shell
npm test                                             # 1000 runs at seed 20261206
FUZZ_SEED=$RANDOM FUZZ_RUNS=5000 npx vitest run tests/differential.test.ts
```

A mismatch prints the fast-check seed and path and a JSON vector to pin in `tests/vectors/`.

## Benchmark

`npm run bench` (or `node bench/run.ts [runs] [out.json]`) compares schemeId 1 and schemeId 3 on sizes, sender time and scan time for 10k announcements. See [`bench/README.md`](bench/README.md).

## Interop report (7 December 2026)

This report is for the standalone package in this repository. It is an independent scheme 3 implementation, not a port of the Rust sources.

| Check | Result |
| --- | --- |
| Official ERC-8441 vectors (`section-1.json` 6 rows + `section-2.json` 23 rows) | 29 of 29 match, 0 mismatches |
| Every official vector row is exercised by a test | 29 of 29 |
| Rust `kohaku-stealth` payment fixture (`tests/vectors/kohaku-rs-payment.json`) | meta-address, announcement scan, and spend key match, 0 mismatches |
| Rust golden values for HKDF keygen seed derivation (from `namnc/pq-stealth-scheme3-public`) | match |
| Vendored NIST ACVP ML-KEM-768 cases | all 26 pass (3 keyGen, 3 encapsulation, 10 decapsulation, 10 encapsulationKeyCheck) |
| Retired-suite vector (`tests/vectors/retired-suite.json`) | late schemeId 3 payment after a cleared ERC-6538 entry matches, 0 mismatches |
| KEM agility (`tests/agility.test.ts`) | 13 tests pass. The ML-KEM-1024 swap is test-only and is not part of ERC-8441 |
| ERC-8543 backup vectors (`tests/vectors/erc8543-backup.json`) | every test case matches |
| Differential fuzz (`tests/differential.test.ts`) | 1000 runs at seed 20261206, 0 disagreements |
| EIP-7702 poisoning vectors (`tests/vectors/poisoning.json`) | 8 of 8 |
| LeanSPHINCS spend estimates (`tests/estimates.test.ts`) | pins qu0b's 4,660 B ~ 322k and 7,740 B ~ 520k floors, the EIP-7976 check, and the recomputed totals |
| Full unit suite | 556 passed, 1 skipped, 0 failures |

How to reproduce:

```shell
npm ci
npm run typecheck
npm run lint
npm test
```

What this does not claim:

- No independent security review has been done.
- Spending keys remain secp256k1, as the ERC specifies. This is not a claim of quantum-safe spending.
- These results are from the fixtures and official vectors vendored in `tests/vectors/`. They are not a live-network survey.
- Byte-for-byte agreement with a future Rust or TypeScript revision is not guaranteed if those references change. Re-run the suite against updated fixtures if they do.

## Acknowledgements

- SergeevDmitry: the external review of 14 December 2026. He found that `encodeAnnounce` accepted a truncated `epk` or empty metadata, that the first announcement for an address hides later metadata, that a broken scheme 3 entry looked like no entry, that `esk` did not follow the section 2.4 draw, that a `schemeId` of NaN threw, that some MUSTs are not reached by the conformance runner, that a reorg can hide an announcement behind a cursor, and a zero stealth key. Each is fixed or answered in the changelog.
- Not covered by that review, and so not covered here either: timing of the noble code paths, the spend route after a CRQC, and the ERC-8499 and ERC-8543 modules and the poisoning module.
- namnc, Pierre and kassandra.eth: ERC-8441 and its official vectors.

## License

MIT. Official ERC-8441 test vectors are CC0, from [ethereum/ERCs](https://github.com/ethereum/ERCs).
