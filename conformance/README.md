# ERC-8441 scheme 3 conformance suite

Checks any ERC-8441 scheme 3 implementation, in any language, against the rules of ERC-8441 Section 2 through four calls: `keygen`, `send`, `scan` and `stealthKey`. ERC-8441 is by namnc; this suite is an independent tool by Sirius and has had no independent review.

## Run it

```
npm install
npm run conformance                                    # this package
node conformance/run.ts ./my-adapter.ts                 # a TypeScript or JavaScript library
node conformance/run.ts --cmd "./my-adapter-binary"     # anything else, JSON lines on stdin and stdout
npm run conformance:rust-ref                            # the ERC author's Rust reference (needs cargo)
TACIT_DIR=./tacit npm run conformance:tacit             # Tacit's scheme 3 exits, from a checkout of z0r0z/tacit
```

Add `--json report.json` for a machine-readable report and `--name "..."` to label a stdio implementation. Exit code 0 means every case passes.

## Spec-trace vectors

For formal verification or a step-by-step comparison, `spec-trace/` records every intermediate value of keygen, send and scan (schemeId 3, schemeId 1, and a draft ML-KEM-1024 suite) with a JSON Schema. See `spec-trace/README.md`.

## Known-answer vectors

`tests/vectors/scheme3-known-answers.json` (issue #15) is a flat list of 12 scheme 3 payments for implementations that want to check themselves without an adapter or this runner. Regenerate it with `npm run known-answers` (`conformance/known-answers.ts`); the output is byte-identical on every run, and `tests/known-answers.test.ts` checks that.

Each entry in `vectors` has:

| Field | Meaning |
| --- | --- |
| `id`, `recipient` | label; recipients A and B are the ones in `generated.json` (same seeds, same payments), C, D and E come from fixed labels |
| `seed` | 128-byte keygen seed (Section 2.1) |
| `metaAddress` | expected 1250-byte meta-address from `seed` |
| `trackingKey`, `spendingKey` | expected 96-byte tracking key (viewing_ec, d, z) and 32-byte spending key from `seed` |
| `esk`, `m` | fixed 32-byte secp256k1 ephemeral secret and 32-byte ML-KEM encapsulation randomness |
| `stealthAddress` | expected stealth address (EIP-55 checksummed) |
| `ephemeralPubKey` | expected 1121-byte ephemeralPubKey (33-byte compressed epk, then the 1088-byte ciphertext) |
| `viewTag` | expected view tag, an integer 0..255 (`metadata[0]`) |
| `stealthKey` | expected one-time private key; its secp256k1 address is `stealthAddress` |

Byte strings are `0x` lowercase hex. To use it from another language: for every vector run keygen on `seed` and compare `metaAddress`, `trackingKey` and `spendingKey`; run generateStealthAddress on `metaAddress` with `esk` and `m` as the sender randomness and compare `stealthAddress` (case-insensitive), `ephemeralPubKey` and `viewTag`; scan an announcement with that address, ephemeralPubKey and metadata `[viewTag]` and expect a match; derive the one-time key and compare `stealthKey`.

## The adapter

See `adapter.ts`. Every byte string is `0x` hex.

| Call | Must do |
| --- | --- |
| `keygen(seed)` | Section 2.1 keygen from 128 bytes. Returns `metaAddress`, `trackingKey` (viewing_ec, d, z: 96 B), `spendingKey`. Throws on any seed the ERC rejects. |
| `send(metaAddress, { esk, m })` | generateStealthAddress with fixed randomness. Returns `stealthAddress`, `ephemeralPubKey` (1121 B), `viewTag`. Throws on a meta-address the ERC rejects. |
| `scan({ trackingKey, spendingPublicKey }, { stealthAddress, ephemeralPubKey, metadata })` | true only for a payment to these keys. A skip returns false and never throws, malformed input included. |
| `stealthKey({ trackingKey, spendingKey }, { stealthAddress, ephemeralPubKey })` | the one-time private key. |

For a library with the Kohaku stealth API (Kohaku TypeScript, erc8441-ts, @ephmoney/stealth-receive `/pq`) the adapter is three lines, see `adapters/kohaku-style.ts`. For another language, answer `{"id":1,"method":"keygen","params":["0x..."]}` with `{"id":1,"result":...}` or `{"id":1,"error":"..."}`, one line each, see `adapters/stdio.ts` and the Rust example in `adapters/rust-ref/`.

## Cases

19 cases. Where an official ERC-8441 Section 2 vector (ethereum/ERCs, CC0) can be driven through the four calls, the case uses it as is. The end-to-end payments in `generated.json` use fixed randomness to the V3-09 recipient; the ERC author's Rust reference reproduces every one of them.

| Id | Rule | Source |
| --- | --- | --- |
| K01 | keygen is deterministic and gives the official meta-address, tracking key and spending key | V3-09 |
| K02 | the seed is exactly 128 bytes; 96 and 127 are errors | V3-01 |
| K03 | spending_seed equal to viewing_ec_seed, d or z is an error | V3-02 |
| K04 | a seed with distinct components is accepted | V3-02a |
| K05 | spending and viewing scalars must be in range (0 and n rejected, n - 1 accepted) | V3-10 |
| M01 | meta-address of 1249 or 1251 bytes is an error | V3-11 |
| M02 | viewing_pk_ec tag 0x05 is an error | V3-03 |
| M03 | a viewing_pk_ec that is not on the curve is an error | V3-12 |
| M04 | an ek that fails the FIPS 203 check is an error | V3-19 |
| P01 | send with fixed randomness gives the frozen address, ephemeralPubKey and view tag (8 payments to A, 1 to B) | Section 2.4 |
| P02 | scan finds every payment | Section 2.5 |
| P03 | the stealth key matches and controls the address | V3-16, Section 2.6 |
| P04 | the view tag is metadata[0]; 57-byte token metadata still matches | V3-08a |
| S01 | wrong-length ephemeralPubKey or empty metadata is a skip, not an error | V3-15 |
| S02 | an epk that is not a valid compressed point is a skip | V3-18 |
| S03 | a view tag mismatch is a skip | V3-14 |
| S04 | right view tag, different announced address is a skip | V3-17 |
| S05 | a tampered ciphertext is a skip (implicit rejection) | V3-06a, V3-14 |
| S06 | another recipient's payment is a skip | Section 2.5 |

`tests/conformance.test.ts` also runs five broken variants of this package (a keygen that pads short seeds, a scanner that throws on malformed input, a little-endian stealth key, a wrong view tag, a scanner that ignores the view tag and address) and checks that each fails exactly the cases that own its rule.

## Results (8 December 2026)

| Implementation | Result |
| --- | --- |
| erc8441-ts (this package) | 19/19 |
| namnc/pq-stealth-scheme3-public 9e05321, crates/per-payment (ERC-8441 author reference, Rust) | 19/19 |
| Kohaku stealth TypeScript, ethereum/kohaku packages/stealth a0b039e | 19/19 |
| @ephmoney/stealth-receive `/pq`, branch feat/create-receiver | 19/19 |
| Tacit, z0r0z/tacit a1342ad1, dapp/stealth-pq.js (`TACIT_DIR=... npm run conformance:tacit`) | 19/19 |

To list your implementation here, open an issue with the `--json` report.
