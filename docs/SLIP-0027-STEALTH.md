# EXPERIMENTAL: ERC-8441 scheme 3 meta-address from one seed via SLIP-0027

Status: experimental and **provisional**. Nothing in this package uses this derivation unless the caller passes `{ experimental: true }`. The default key derivation of this package is unchanged.

The vectors are provisional until the first label of the SLIP-0027 path settles ([ethereum-magicians.org/t/30375/47](https://ethereum-magicians.org/t/30375/47)) and until SLIP-0027 has a secp256k1 row. Every value below can change.

## Why

ERC-8499 is being rebuilt on [SLIP-0027](https://github.com/satoshilabs/slips/blob/master/slip-0027.md) (satoshilabs/slips, initial commit `059d2025`, 1 December 2026). SLIP-0027 derives the inputs of key generation as [SLIP-0021](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) nodes and leaves the path above the scheme label to the application.

On [satoshilabs/slips issue 2134](https://github.com/satoshilabs/slips/issues/2134) the SLIP-0027 author wrote that an application secret made of key pairs is better derived as those key pairs: the ERC-8441 seed is an ML-KEM-768 key pair and two secp256k1 key pairs, derived below the account, with ERC-8441 as a script type. That needs a secp256k1 row in the SLIP-0027 registry, which does not exist yet.

This page implements that shape so it can be reviewed early. It is an independent implementation, not a proposal of labels.

## Provisional path

```
m / <first label> / "60" / <account> / "erc-8441" / <index> / <role> / <scheme label> / <input label>
```

| Level | Provisional value | Why |
| --- | --- | --- |
| first label | `SLIP-9999` (placeholder of the SLIP-0027 examples) | Not settled. SatoshiLabs prefer a SLIP number. Override with `firstLabel`. |
| coin type | `60` | SLIP-0044 Ether, as in the SLIP-0027 account-based example. |
| account | shortest decimal ASCII | SLIP-0027 integer labels. |
| script type | `erc-8441` | The script type SatoshiLabs named for ERC-8441. |
| index | shortest decimal ASCII | One meta-address among several. |
| role | `spend` or `view` | Above the scheme label, so one node holds both viewing keys of one index. |
| scheme label | `secp256k1` (provisional, no registry row) or `ML-KEM-768` | |
| input label | `sk` (provisional) for secp256k1, `d` and `z` for ML-KEM-768 | `d` and `z` are the SLIP-0027 registry labels. |

Role above the scheme label departs from the recommended order of SLIP-0027 (scheme label above labels that enumerate key pairs). SLIP-0027 rationale 4 allows the opposite order where keys of several schemes are used together and the node that determines them is handed to another party. That is the scanner case: the node

```
m / <first label> / "60" / <account> / "erc-8441" / <index> / "view"
```

determines `viewing_ec`, `d` and `z` of exactly one meta-address, and no spending key. If the role sat below the scheme label, a scanner would need two nodes, or a parent node that also determines every other index.

## Key generation

```
spending_seed   = Key(m / ... / index / spend / secp256k1 / sk)
viewing_ec_seed = Key(m / ... / index / view  / secp256k1 / sk)
d               = Key(m / ... / index / view  / ML-KEM-768 / d)
z               = Key(m / ... / index / view  / ML-KEM-768 / z)
seed_8441       = spending_seed || viewing_ec_seed || d || z
```

`seed_8441` goes through ERC-8441 section 2.1 key generation unchanged.

A secp256k1 candidate outside `[1, n - 1]` is replaced by the value at `... / sk / <retry>`, starting at `0`, as SLIP-0027 rationale 3 sketches for range restricted inputs. This happens with probability about `2^-128`.

## API

```ts
import { slip0027StealthFromPhrase, slip0027ViewIndexNodeFromPhrase, slip0027TrackingKeyFromViewNodeData } from 'erc8441-ts';

const keys = slip0027StealthFromPhrase(phrase, { experimental: true, account: 0, index: 0 });
keys.metaAddress;     // 1250 bytes, ERC-8441 scheme 3
keys.trackingKey;     // viewing_ec || d || z
keys.viewIndexNode;   // 64-byte node to hand to a scanner, one per meta-address

const node = slip0027ViewIndexNodeFromPhrase(phrase, { experimental: true });
const scanner = slip0027TrackingKeyFromViewNodeData(node, { experimental: true });
```

Without `{ experimental: true }` every function throws.

## Vectors and cross-check

`assets/slip0027-stealth/oracle.py` is the deterministic generator. It uses only the Python standard library for SLIP-0021 nodes and the BIP-39 seed, the `cryptography` package for secp256k1 public keys, and the `openssl` CLI (OpenSSL 3.5) for ML-KEM-768 key generation from `d || z`. It writes `assets/slip0027-stealth/vectors.json`.

Before writing, it checks itself against the published vectors: the four keys of the SLIP-0021 example, and all 148 SLIP-0027 vectors (input values, plus the ML-KEM-768 public key hashes through openssl).

`tests/slip0027-stealth.test.ts` is the second path: erc8441-ts with @noble libraries recomputes every case and compares the scalars, `d`, `z`, the public keys, the SHA-256 of `ek`, the keccak256 of the meta-address, the viewing index node, and the tracking key derived from that node alone.

```
python3 assets/slip0027-stealth/oracle.py --check
npx vitest run tests/slip0027-stealth.test.ts
```

| Case | keccak256(meta-address) |
| --- | --- |
| `abandon` x11 `about`, account 0, index 0 | `4f31129ad2fcbe66056bf86c4d752940bc2c13b9d2943aa83365ce08b73de250` |
| `abandon` x11 `about`, account 0, index 1 | `1896d61146f3be7f92c6a4aac4de60bf8d58e9a9a73ef06d3b08b571c019b201` |
| `abandon` x11 `about`, passphrase `TREZOR`, account 0, index 0 | `9632864757b0bc22d344a5274252836bac8ddd51f60f83d1352adcfa77041f73` |
| `abandon` x23 `art`, account 1, index 0 | `33b75ba9363bc22933c9dff5f142ec7c38e4f992fdd2a4dc2d37906b307d191b` |
| `all` x12 (the SLIP-0027 master secret), account 0, index 0 | `67c4a86ce742041d96ec806234663c60b6f6f4d7462996a62e35df5a049af290` |

All values provisional.

## Open points

1. The first label.
2. The secp256k1 registry row: scheme label and input label.
3. Whether the role sits above or below the scheme label.
4. The script type label for ERC-8441 (`erc-8441` here).
5. Whether ERC-8499 defines this path itself once it is rebuilt on SLIP-0027.
