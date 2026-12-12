# Soundness notes for erc8441-ts

What this package promises for ERC-8441 scheme 3 (schemeId 3: ML-KEM-768 plus secp256k1 ECDH), what each promise rests on, and which test fails if it breaks. This is an engineering statement about this implementation, not a proof and not an audit. No independent third-party review has been done.

Run it: `npx vitest run tests/soundness.test.ts` (22 tests, about 2 seconds). Every test name starts with its invariant id.

## Notation

`ss = SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)` (section 1.1). `H(ss) = SHA256("pq-stealth/offset/v1" || ss)` read as a scalar, only if it lies in 1..n-1. `stealth_pk = spending_pk + H(ss)G`, `stealth_sk = (spending_sk + H(ss)) mod n`. `view_tag = first byte of a hash of ss`.

## Double sealing

Every payment is sealed twice to the recipient: a secp256k1 ECDH with `viewing_pk_ec` gives `ss_ec`, an ML-KEM-768 encapsulation to `ek` gives `ss_pq`, and both enter the one combiner above. Linking a payment to its recipient from public data needs `ss`, so it needs **both** halves. Breaking secp256k1 alone (a future quantum computer) yields `ss_ec` but not `ss_pq`; breaking ML-KEM alone yields `ss_pq` but not `ss_ec`. S3 and S4 below are the tests that each half really is bound in.

## Threat model

| Attacker | Has | Result with scheme 3 |
|---|---|---|
| Chain observer today | every announcement and registry entry | cannot link a payment to its recipient |
| Harvest now, decrypt later (secp256k1 broken later) | the same data, recorded today | still cannot link: `ss_pq` is missing |
| Quantum attacker at spend time | public keys exposed when a one-time address spends | **can forge ECDSA spends**: the spend path is not post-quantum |
| Holder of the tracking key (scanning service) | `viewing_ec`, `d`, `z` | finds the recipient's payments, cannot spend (S2) |
| Malicious announcer | can publish any announcement | cannot make the scanner match a wrong address or throw (S6, S7, S11) |
| Whoever controls the registry or RPC answer | the meta-address the payer reads | out of scope: the payer pays that meta-address. A backup check record pins the recipient's own meta-address (S12) |

## Invariants

| Id | Invariant | Why it holds | Test |
|---|---|---|---|
| S1 | Completeness. An honest payment is found by the recipient's scanner and the one-time key controls exactly the announced address. | The sender and the scanner compute the same `ss` (ECDH is symmetric, ML-KEM decapsulation inverts encapsulation) and derive the address the same way. | `S1` |
| S2 | Recipient binding. Another recipient does not find the payment, and a wrong spending key cannot produce a key for it. A view-only tracking key finds payments but cannot spend. | `ss` needs `viewing_ec` and the ML-KEM decapsulation key. The spend key needs `spending_sk`, which is not in the tracking key. `stealthKeyFor` recomputes the address and throws `key-mismatch` unless the key controls it. | `S2` (2 tests) |
| S3 | Hybrid binding. Corrupting only the ECDH half (`epk`) or only the ML-KEM half (`ct`) of the announced `ephemeralPubKey` makes the scanner skip it. | Both halves enter the combiner. ML-KEM uses implicit rejection, so a corrupted ciphertext decapsulates to an unrelated secret instead of an error. | `S3` (2 tests) |
| S4 | Combiner binding. Changing any one of `ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek`, or the domain separator, changes `ss`. Fields of the wrong length are refused, never padded. | Fixed-length fields are concatenated without prefixes, so a length check is what keeps the encoding injective. `assertLength` runs on every field. | `S4` (3 tests) |
| S5 | Address derivation. The address of `spending_pk + H(ss)G` equals `deriveStealthAddress`, for random secrets. | Direct implementation of section 2.4. The vectors V3-13 and V3-16 pin the exact bytes (in `tests/sender.test.ts`). | `S5` |
| S6 | Announcement binding. The scanner skips an announcement whose address differs by one bit, whose view tag is wrong, or whose `schemeId` is not 3. Metadata after the first byte never causes a skip. | The scanner re-derives the address and compares all 20 bytes. The view tag is a filter only: it is never trusted as proof. | `S6` (3 tests) |
| S7 | Totality. Hostile or malformed announcements (wrong lengths, points that are not on the curve, empty metadata, bad address) return `null`. They never throw and never match. 500 random announcements give 0 matches. | Every length and point check happens before any secret-dependent work and returns `null`. | `S7` (2 tests) |
| S8 | Freshness. 20 payments to one meta-address give 20 distinct addresses and 20 distinct `epk`, all found. No announced address equals the recipient's spending address. | Fresh `esk` and fresh encapsulation randomness per payment. | `S8` (2 tests) |
| S9 | Determinism. Keys are a pure function of the seed. The sender with fixed randomness is repeatable, and other randomness gives another address. | `generateKeys` and `generateStealthAddress(…, testing)` have no hidden state. | `S9` (2 tests) |
| S10 | Loud failure. A wrong-length or corrupted meta-address, a tracking key that does not belong to the meta-address, a bad key length and a seed with reused parts are refused with a `StealthError`. | A scanner that silently finds nothing would look like "no payments". Construction fails instead. | `S10` (3 tests) |
| S11 | Replay safety. Replaying an announcement gives one match per address. | Matches are deduplicated by stealth address, because anyone can re-announce. | `S11` |
| S12 | Backup check. The record kept next to the 24 words has a checksum over the public meta-address and ERC-8543 commitment; a swapped meta-address, an unknown version or schemeId, or words that restore another meta-address are refused. | `keccak256` over a tagged ABI tuple; version and schemeId checked before anything else. | `tests/backup-check.test.ts` (7 tests) |
| S13 | EIP-8141 claim key. ML-DSA-44 and leanSPHINCS proof frames use the full 32-byte `keccak256(pk)`; a key that is not the hash of the proof's `pk`, or a `pk` of the other scheme's length, is refused. | One table and one function (`pqClaimKey`) for both verifiers. | `tests/eip8141-claimkey.test.ts` (7 tests) |

## Mutation check (10 Dec 2026)

Three deliberate breaks were applied to a scratch copy and each made the suite fail, then were reverted:
- scanner stops comparing the derived address with the announced one: S6 and S7 fail;
- combiner drops `ek`: S4 fails;
- combiner replaces `ss_pq` with zeros: S4 fails.

## What this does not cover

- **Spending is ECDSA.** Scheme 3 protects discovery against a later quantum attacker. It does not protect the one-time key from a quantum attacker. An account that can still sign with ECDSA stays exposed when ECDSA breaks.
- **The sender knows the payment.** The payer always recognises their own payment.
- **Sender, amount and time are public** on chain. Only the link to the recipient is hidden.
- **ML-KEM and secp256k1 are taken from `@noble/post-quantum` and `@noble/curves`.** This package does not re-prove them. The KEM and ECDH correctness is exercised through the ACVP vectors and through the conformance suite (`npm run conformance`, 19 cases).
- **Side channels.** Constant-time behaviour is that of the noble libraries. This package has not been measured for timing leaks.
- **The view tag leaks 8 bits per payment** to anyone who holds the tracking key, by design. It is a scanning speed filter.
- **Randomness quality** depends on the platform CSPRNG (`crypto.getRandomValues`).
- **No external audit.** Differential tests against the Snap and the spec oracle (1,000 runs) and the conformance suite (4 implementations pass 19 of 19) are cross-checks, not a review.

## How to report a problem

Open an issue at https://github.com/siriusthemaster/erc8441-ts/issues.
