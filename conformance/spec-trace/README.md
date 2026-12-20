# Spec-trace vectors

Step-by-step vectors for ERC-8441 schemeId 3, ERC-5564 schemeId 1 and a **draft** ML-KEM-1024 suite. Every intermediate value of keygen, send, scan and the one-time key is recorded as one step, so a Lean model (or any other formal or independent implementation) can be checked against this implementation value by value instead of only on the final address.

ERC-8441 is by namnc. These vectors are an independent tool from erc8441-ts (Sirius (@siriusthemaster)) and have had no independent review.

| File | Status | Positive | Negative | Mismatch |
| --- | --- | --- | --- | --- |
| `scheme3.json` | normative, ERC-8441 schemeId 3 (ML-KEM-768) | 10 | 21 | 10 |
| `scheme1.json` | normative, ERC-5564 schemeId 1 | 6 | 5 | 3 |
| `mlkem1024-draft.json` | **DRAFT**, not in ERC-8441, no schemeId assigned | 4 | 8 | 1 |
| `schema.json` | JSON Schema (draft 2020-12) for all three files | | | |

```
npm run spec-trace     # regenerate (deterministic)
npx vitest run tests/spec-trace.test.ts
```

## Format

A file has a `suite` header and a list of `vectors`. A vector is an ordered list of steps:

```json
{ "id": "r.ss_pq", "op": "mlkem.decaps", "args": ["dk", "r.ct"], "params": { "parameter_set": "ML-KEM-768" }, "spec": "FIPS 203 Decaps (implicit rejection)", "value": "0x..." }
```

- `value = op(values of args, params)`. Args always name earlier steps.
- Values are `0x` lowercase hex bytes, a byte (0 to 255), a boolean (a check), or `null` (the step failed: range check, invalid scalar or point).
- Step ids: no prefix for keygen, `s.` sender, `r.` receiver, `n.` the changed input of a negative vector, `b.` the buggy variant of a mismatch vector.
- `base`: a negative or mismatch vector starts from the replayed environment of its base vector (same file), then adds its own steps.
- `expect`:
  - `match`: every `*_ok` step is true, ending with `r.stealth_sk_ok` (the one-time key controls the announced address).
  - `reject`: input the ERC rejects; the last step (`step`) is false or null. `library_error` is the `StealthError` code this package throws.
  - `no-match`: the scanner skips; the last step is the failing check.
  - `differs`: a common implementation mistake (`buggy`) gives a different value than the spec (`correct`).
- `outputs` on positive vectors: meta-address, tracking key, stealth address (EIP-55), `epk || ct`, view tag, one-time key.

## Ops

Reference semantics are in `ops.ts` (about 300 lines on @noble primitives). All integers are big-endian.

| Op | Meaning |
| --- | --- |
| `input` | given value |
| `utf8` | UTF-8 bytes of `params.text` (domain separators) |
| `slice`, `concat` | `x[start:end]`, concatenation with no length prefixes |
| `sha256`, `sha3_256`, `keccak256` | hash of one byte string |
| `byte_at` | `x[index]` as a number |
| `eq`, `neq` | equality of two values |
| `bytes.length_check` | `len(x) == params.length` |
| `bytes.xor_byte`, `bytes.reverse` | used only to build negative and mismatch inputs |
| `scalar.check` | 32 bytes and `1 <= x < n` |
| `scalar.range_check` | `x` if `1 <= x < n`, else null (never reduced) |
| `scalar.add_mod_n` | `(a + b) mod n`, null if 0 |
| `scalar.mod_n` | mismatch vectors only |
| `secp256k1.point_check` | 33-byte SEC1 compressed point on the curve |
| `secp256k1.mul_g` | `compress(k*G)` |
| `secp256k1.ecdh_x` | x coordinate of `k*P` (32 bytes), ERC-8441 `ss_ec` |
| `secp256k1.ecdh_compressed` | `compress(k*P)` (33 bytes), ERC-5564 scheme 1 `s` |
| `secp256k1.ecdh_uncompressed` | mismatch vectors only |
| `secp256k1.add_mul_g` | `compress(P + s*G)`, null at infinity |
| `secp256k1.decompress` | 65-byte `0x04 || x || y` |
| `eth.address` | `keccak256(u[1:65])[12:32]` |
| `mlkem.ek_check` | FIPS 203 section 7.2 encapsulation key check |
| `mlkem.keygen_internal.ek`, `.dk` | FIPS 203 `ML-KEM.KeyGen_internal(d, z)` |
| `mlkem.encaps_internal.ct`, `.ss` | FIPS 203 `ML-KEM.Encaps_internal(ek, m)` |
| `mlkem.decaps` | FIPS 203 `ML-KEM.Decaps(dk, ct)`, implicit rejection |

## What the tests check

`tests/spec-trace.test.ts`:

1. Regenerating gives byte-identical files. The generator itself refuses to write a positive vector this package does not reproduce (keygen, send, scan, one-time key) and records the library's behaviour on every negative vector.
2. All three files validate against `schema.json`, and the schema op list equals `ops.ts`.
3. Every step of every vector replays with `ops.ts`, and every vector ends the way its `expect` says. Changing one intermediate value fails the replay.
4. Independent cross-checks: scheme 3 positives against `tests/oracle/spec-oracle.ts` (written from the ERC text, no shared code); recipient A against the official ERC-8441 vector V3-09; A-0 to A-3 and B-0 against `conformance/generated.json`; scheme 1 positives against @ephmoney/stealth-receive.

## Inputs

- schemeId 3 recipient A is the official V3-09 seed, B is recipient B of `conformance/generated.json`, C and D come from `SHA256("erc8441-spec-trace/v1/" || label)`. `esk` and `m` are fixed per vector.
- schemeId 1 seeds are `spending_sk || viewing_sk` (64 bytes) from the same labels. ERC-5564 writes `s_h = h(s)` without pinning how the shared point `s` is encoded; these vectors hash the 33-byte compressed point, as common implementations do, and the mismatch vectors show the uncompressed and x-only variants.

## The ML-KEM-1024 draft

Proposed on Ethereum Magicians (ERC-8441 topic, post 25): ML-KEM-1024 as an additional suite, schemeId 3 frozen as ML-KEM-768. Next free schemeId (unassigned here, `scheme_id: null`), combiner domain `pq-stealth/hybrid-payment-1024/v1`, offset and 1-byte view tag rules unchanged. Meta-address 1634 bytes, `epk || ct` 1601 bytes. Same seeds as `scheme3.json`, so the two files can be diffed per recipient. Values change if the final suite differs.
