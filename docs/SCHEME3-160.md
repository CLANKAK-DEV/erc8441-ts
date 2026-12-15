# Where scheme 3 stands against the 160-bit target

Status note, 15 Dec 2026. Engineering review by an independent implementer of ERC-8441 (not the author). It is not an audit and not a proof. The full component table is in [SECURITY-LEVEL-160.md](SECURITY-LEVEL-160.md).

## The two posts this note follows

**Vitalik Buterin, ["Why 160 bits should be Ethereum's long-term security level"](https://ethereum-magicians.org/t/why-160-bits-should-be-ethereums-long-term-security-level/30775) (14 Dec 2026).** The latest leanSPHINCS and leanXMSS parameters go from 144 to 160 bits. Adopting that means every other Ethereum component should eventually reach 160 bits too, the next time it is revamped, so that no single door is weaker than the rest. The reason to go above 128 is long-term certainty against unknown (including AI-assisted) cryptanalysis of hashes, because light clients, hardware wallets, bridges and STARK verifiers want to be fixed without an upgrade key. 160 is chosen over 144 (too small a gain) and over 192 (diminishing returns, and above 160 the 20-byte address format would have to change). Keeping 20-byte addresses at 160 means explicitly giving up their collision resistance. Cost: O(λ) parts grow about 1.25x, signatures and STARKs about 1.56x. Next steps named in the post: leanVM on a 192-bit field within weeks, EIP-8288 with leanPCS in about six months, everything else at its next revamp.

**ariutokintumi, [reply 6](https://ethereum-magicians.org/t/why-160-bits-should-be-ethereums-long-term-security-level/30775/6) (15 Dec 2026).** If 160 is final, make it a rule: one verifier address, one parameter set. A new set gets a new address and the old address keeps verifying. EIP-8141 does not do that yet: on 11 Dec the leanSPHINCS set at 0x81a3 was replaced in place (36-byte key instead of 32, new signature format), and lean-sphincs has since moved to 20-byte hashes. Nothing was live, so nothing broke, but after launch the same swap would lock every account that hard-codes the address. Example on hegota-devnet-0: an EOA migrated with EIP-7851 (ECDSA off), held only by a leanSPHINCS key, whose rotation needs a signature checked at that same address.

## Where scheme 3 stands

| Part | Today | Against 160 |
|---|---|---|
| Discovery (who was paid) | Needs both the secp256k1 ECDH secret and the ML-KEM-768 secret, combined with SHA3-256 | **Meets.** min(hash 256, max(ECDH 128, ML-KEM-768 182)) = 182 classical bits. The ML-KEM half alone is above 160. No wire format change needed. |
| Stealth address | 20-byte `keccak256(stealth_pk)[12:]` | **Meets for preimage, no margin (160).** Collision is 80 bits, given up by design as the post says. Treat a payment as final after the sweep. |
| View tag | 1 byte | Not a security parameter. |
| Spending | secp256k1 one-time key | **Below (about 128 classical, broken by Shor once exposed).** Scheme 3 protects discovery, not spending. The way out is spend-side: EIP-7851 `0xef0101` to retire ECDSA, and a hash-based owner. |
| PQ signature sets this package and its siblings target | ML-DSA-44, 144-bit leanSPHINCS, SLH-DSA-SHA2-128s | **Moved.** Defaults are now `leansphincs-160` (EIP-8141 frames, 7702-receive owner delegate), ML-DSA-65 and SLH-DSA-SHA2-192s (stealth-receive verifier). The older sets stay available only with an explicit `allowBelow160` opt-in (or `LeanSphincsOwner7702Legacy144`). |

So: **scheme 3 discovery is already at 160 bits; the gap is on the spend side, and that is where the defaults moved.**

## How reply 6 is applied here

- Each parameter set has its own scheme id (`leansphincs` for the 144-bit set at 0x81a3, `leansphincs-160` for the new one) and its own parameter set id (`PQ_PARAM_SET_IDS`, lengths included). A change of lengths is a new id, never an edit of the old one.
- The 160-bit sets have `verifier: null` until an EIP assigns an address, and `assertVerifierPinned` then needs an explicit address. No address is assumed.
- Verifiers are pinned by address plus code hash plus parameter set (`assertVerifierPinned`, stealth-receive `pinnedCodeHashes`, 7702-receive immutables).

## Open points

- EIP-8141 still specifies the 144-bit set (36-byte pk, 5646-byte signature, `msg || 4 zero bytes`). The 160-bit message padding here (`msg || 8 zero bytes` to lean-sphincs `MSG_LEN = 40`) is provisional until the EIP is updated.
- ERC-8543 recovery keys stay ML-DSA-44 (alg 0xd1) because the deployed registry and EIP-7932 define no ML-DSA-65 type.
- leanSPHINCS is under audit (lean-sphincs README). Its README gives 159-bit SUF-CMA (single user) for the 160-bit set.
- Milestone: 28 Dec 2026.
