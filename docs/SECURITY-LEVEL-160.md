# 160-bit security audit of ERC-8441 scheme 3 (15 Dec 2026)

Context: Vitalik's post ["Why 160 bits should be Ethereum's long-term security level"](https://ethereum-magicians.org/t/why-160-bits-should-be-ethereums-long-term-security-level/30775) (14 Dec 2026). leanSPHINCS and leanXMSS move from 144 to 160 bits, and every other Ethereum component is expected to reach 160 bits the next time it is revamped. The post keeps 20-byte addresses at that level and says this "requires explicitly accepting that we are giving up on collision resistance".

This note checks every cryptographic component that ERC-8441 scheme 3 (and the helpers in this package) relies on against that target. It is an engineering review by the implementer, not an audit and not a proof. Numbers are the published estimates listed under Sources; nothing here was re-derived.

## How to read the table

- **Classical bits**: log2 of the cost of the best known classical attack on the property that matters for this component.
- **Quantum bits**: the same with the best known quantum attack. For generic hash attacks we use Grover (preimage, 2^(n/2)) and BHT (collision, 2^(n/3)). These are the textbook figures. Real quantum cost is higher, because Grover does not parallelise well and BHT needs 2^(n/3) quantum memory (Bernstein 2009 argues no quantum collision attack beats the classical one in total cost). NIST categories count the same way, which is why a 256-bit hash is category 5.
- **Target**: 160 classical bits, the level the post sets. The post itself pairs 160 bits with 20-byte hashes in leanSPHINCS and leanXMSS, so it counts a hash of n bits as roughly n bits of preimage security. We report the quantum column so the gap is visible, not as a separate pass mark.
- **Property**: we only score the property scheme 3 actually depends on. A 32-byte hash has 128-bit collision resistance, but if no path relies on collisions, that row passes.

## Summary

| Verdict | Components |
|---|---|
| Meets 160 with margin | ML-KEM-768 (core-SVP), ML-KEM-1024, SHA3-256 combiner, SHA-256 offset, HKDF-SHA256 keygen, keccak256 32-byte claim key and commitments (preimage), scheme 3 discovery as a whole (classical) |
| Meets 160, no margin | 20-byte address preimage, ERC-8543 / EIP-7932 20-byte key address (preimage) |
| Below 160, accepted by design | secp256k1 ECDH (hybrid half), 20-byte address collision, 1-byte view tag (not a security parameter) |
| Below 160, action needed | secp256k1 ECDSA spend key, ML-DSA-44 (ERC-8543 recovery, EIP-8141 frame), leanSPHINCS constants in this package (144-bit set, 36-byte key), SLH-DSA-SHA2-128s where used |

Scheme 3 **discovery privacy** reaches 160 bits classically, because the payment link needs both the ECDH and the ML-KEM-768 secret and the ML-KEM half alone is above 160. The weak points are not in discovery: they are the **ECDSA spend key**, the **20-byte address** and the **post-quantum signature parameters** we currently target (ML-DSA-44, the 144-bit leanSPHINCS set).

## Component table

| # | Component | Where in scheme 3 | Property that matters | Classical bits | Quantum bits | Verdict vs 160 | Mitigation |
|---|---|---|---|---|---|---|---|
| 1 | secp256k1 ECDH (`ss_ec`) | First half of the hybrid secret | Computational Diffie-Hellman | ~128 (Pollard rho, sqrt of the 2^256 group order) | ~0 (Shor) | **Below, accepted.** Not a standalone guarantee: discovery needs both halves (SOUNDNESS.md, Double sealing). | None needed in scheme 3. A future suite can keep it as defence in depth against a KEM break. |
| 2 | ML-KEM-768 (`ss_pq`, FIPS 203, NIST category 3) | Second half of the hybrid secret, schemeId 3 | IND-CCA2 of the KEM | 182 core-SVP (Kyber round 3 spec); category 3 = at least AES-192 key search | 165 core-SVP | **Meets, thin quantum margin** (5 bits over 160 on core-SVP; gate-count estimates are higher). | Keep schemeId 3 on ML-KEM-768. Track lattice estimates. ML-KEM-1024 is ready as a backend if the margin shrinks (row 3). |
| 3 | ML-KEM-1024 (FIPS 203, category 5) | `ML_KEM_1024` backend in `src/kem.ts`, not part of ERC-8441 | IND-CCA2 | 256 core-SVP | 232 core-SVP | **Meets with margin.** | Cost: `ek` 1568 B (+384 vs 1184), `ct` 1568 B (+480 vs 1088), so the meta-address grows to 1634 B and `ephemeralPubKey` to 1601 B. Needs its own schemeId, combiner domain and vectors (see `src/suite.ts`). Not needed to reach 160. |
| 4 | Hybrid combiner `SHA3-256(DS ‖ ss_ec ‖ ss_pq ‖ epk ‖ ct ‖ V ‖ ek)` | Section 1.1, gives `ss` | Preimage / KDF: recovering `ss` from public data | 256 (output), so the secret is bounded by the halves: max(128, 182) = 182 | 128 (Grover on a 256-bit secret); the KEM half is 165 | **Meets.** Collision resistance (128) is not used: every input is fixed length (S4) and the attacker cannot choose `ss_ec` and `ss_pq` together. | None. If the protocol moves to 40 or 48-byte hashes, prefer SHAKE256 over SHA3-384 (docs/view-tag-hash-length.md: 18 vs 24 permutations). |
| 5 | Offset `SHA256("pq-stealth/offset/v1" ‖ ss)` read as a scalar | Section 2.4, `stealth_pk = spending_pk + H(ss)G` | Preimage / PRF | 256 | 128 (Grover) | **Meets.** | None. The resulting key is a secp256k1 key, see row 11. |
| 6 | View tag `SHA256("pq-stealth/view-tag/v1" ‖ ss)[0]`, 1 byte | Announcement metadata byte 0 | Filter only, 1/256 false positives | 8 (by design, not a security parameter) | 8 | **Not applicable.** Publishing 8 bits of a hash of `ss` leaves 248 bits of the secret unknown. | Do not lengthen it for the 160-bit move (docs/view-tag-hash-length.md). Keep the input inside one SHA-256 block (54 of 55 bytes used). |
| 7 | 20-byte stealth address, targeted (second) preimage | Section 2.4, `keccak256(stealth_pk)[12:]` | Find a different key that controls a given stealth address | 160 | 80 (Grover) | **Meets, no margin.** This is exactly the level the post accepts for 20-byte addresses. | None in scheme 3. A 40-byte address rollout, if Ethereum adopts one, would raise it. |
| 8 | 20-byte stealth address, collision | Same | Find two keys with the same address. In scheme 3 a payer could grind ephemeral keys until a stealth address also matches a key the payer controls, then take the payment back after the recipient sees it. | 80 (birthday, 2^80 EC multiplications and matching memory) | ~53 (BHT), not cheaper than classical in practice | **Below, accepted by design** (the post gives up 20-byte collision resistance). | Treat a received payment as final only after the sweep (sweeping moves it to an address the payer could not have ground). For identifiers that must resist collisions use full 32-byte hashes, as the EIP-8141 claim key already does (row 9). |
| 9 | keccak256, 32-byte outputs: EIP-8141 claim key `keccak256(pk)`, ERC-8543 commitment `keccak256(alg ‖ pk)`, ERC-6538 and ERC-5564 storage | `src/eip8141.ts`, `src/erc8543.ts` | Second preimage (an attacker must match an honest key's hash). A collision only gives the attacker two keys of their own. | 256 preimage, 128 collision | 128 preimage, ~85 collision (BHT) | **Meets** for every path we use (all are second-preimage). | Keep claim keys at 32 bytes, never truncate to 20 (S13). The backup-check checksum (S12) is not in this row: it is an unkeyed integrity check against typos and corruption, anyone can recompute it, and a swapped meta-address is caught by re-deriving it from the 24 words, not by hash resistance. Note: Keccak-f[1600] itself has only reduced-round attacks (6 of 24 rounds), per the post. |
| 10 | HKDF-SHA256 keygen (`deriveKeygenSeed`) and the 24-word backup | `src/derive.ts`, wire compatible with `pqsa_core` | PRF security; seed entropy | min(256, seed entropy) = 256 for a 24-word seed | 128 (Grover on the seed) | **Meets.** | Keep 24 words (256 bits). A 12-word seed (128 bits) would be below 160. |
| 11 | secp256k1 ECDSA spend key of the one-time address | Spending: `stealth_sk = spending_sk + H(ss)` | Discrete log of an exposed public key | ~128 | ~0 (Shor, once the key is exposed by the first spend) | **Below, action needed.** Already listed in SOUNDNESS.md: scheme 3 protects discovery, not spending. | Retire ECDSA on the one-time account (EIP-7851 `0xef0101`) or move control to a hash-based owner: leanSPHINCS owner variant in 7702-receive, codehash-pinned verifier. |
| 12 | ML-DSA-44 (FIPS 204, NIST category 2) | ERC-8543 PQ recovery key, EIP-8141 frame helper (`src/eip8141.ts`), stealth-receive PQ verifier | EUF-CMA | 123 core-SVP (Dilithium round 3 spec) | 112 core-SVP | **Below, action needed.** Below 128 on core-SVP as well. | ML-DSA-65 (182 / 165, category 3) is the smallest set at 160. Cost: pk 1952 B (+640), signature 3309 B (+889). Add it as a second registered algorithm, keep ML-DSA-44 readable. |
| 13 | leanSPHINCS as encoded in this package (EIP-8141 after EIPs PR 12912: 18-byte `PK.seed` and `PK.root`, 36-byte pk, 5646-byte signature) | `LEANSPHINCS_*` constants, claim key | EUF-CMA, hash width n = 18 bytes | 144 (the set agreed in early December) | 72 (Grover on n = 144), counted as 144 under the post's convention | **Below, action needed.** lean-sphincs has already moved to 20-byte hashes for 160 bits (Magicians 30775/6), so our 36 / 5646 constants describe the old set. | Add the 160-bit set (n = 20, 40-byte pk) as a separate parameter set id when EIP-8141 is updated, keep the 144-bit constants for vectors. Pin the verifier by code hash and parameter set, never by address alone: the set at `0x81a3` was replaced in place on 11 Dec (30775/6). |
| 14 | SLH-DSA (FIPS 205), where used: SLH-DSA-SHA2-128s in stealth-receive's PQ verifier; Glaux uses SLH-DSA for EIP-7851 migration | stealth-receive `src/pq/verifier.ts` | EUF-CMA, n = 16 | 128 (category 1) | 64 Grover, category 1 | **Below, action needed.** | SLH-DSA-192s (n = 24, category 3) meets 160. Signature grows from 7856 B to 16224 B. For on-chain use prefer the 160-bit leanSPHINCS set (row 13). |
| 15 | Scheme 3 discovery as a whole (rows 1, 2, 4 to 7) | Linking a payment to its recipient | Both secrets needed | min(hash 256, max(ECDH 128, KEM 182)) = **182** | KEM half 165 core-SVP; generic bound on `ss` 128 | **Meets.** | None. Harvest now, decrypt later still fails while ML-KEM-768 holds. |

## What changes for this package

1. Nothing in the scheme 3 wire format has to change to meet 160 bits for discovery.
2. Spend-side work is where the 160-bit level bites: rows 11 to 14. The leanSPHINCS owner in 7702-receive and the verifier pin (address plus code hash plus parameter set) are the first two steps.
3. Constants that encode a parameter set (rows 12 to 14) are pinned by `tests/security-level-160.test.ts`, so a change to them fails until this table is updated.

## Sources

- V. Buterin, "Why 160 bits should be Ethereum's long-term security level", Ethereum Magicians topic 30775, 14 Dec 2026, and replies 2 to 6 (reply 6: in-place replacement of the leanSPHINCS set at 0x81a3 on 11 Dec, lean-sphincs at 20-byte hashes).
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and the NIST PQC security categories 1 to 5.
- CRYSTALS-Kyber round 3 specification, core-SVP table: Kyber768 182 / 165, Kyber1024 256 / 232.
- CRYSTALS-Dilithium round 3 specification, core-SVP table: Dilithium2 123 / 112, Dilithium3 182 / 165, Dilithium5 252 / 229.
- D. J. Bernstein, "Cost analysis of hash collisions: will quantum computers make SHARCS obsolete?" (2009), on BHT versus parallel classical collision search.
- Brassard, Hoyer, Tapp, "Quantum cryptanalysis of hash and claw-free functions" (1998).
- ethereum/EIPs PR 12912 (leanSPHINCS in EIP-8141) and PR 12902 (ML-DSA-44 protocol verifier).
- This repo: SOUNDNESS.md, docs/PQ-STATUS.md, docs/view-tag-hash-length.md.
