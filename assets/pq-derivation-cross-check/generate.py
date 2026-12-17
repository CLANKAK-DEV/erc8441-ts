#!/usr/bin/env python3
"""Independent second implementation and checker for the ERC-8441 PQ derivation cross-check vectors.

Shares no code with erc8441-ts. BIP-39 seed with hashlib.pbkdf2_hmac, SLIP-0010 and SLIP-0021 nodes with
hmac, secp256k1 public keys with the cryptography package (OpenSSL), ML-KEM-768 key generation from d || z
with the openssl CLI (OpenSSL 3.5, hexseed), Keccak-256 in pure Python (helpers reused from
assets/slip0027-stealth/oracle.py, which is also Python-only).

Usage:
    python3 assets/pq-derivation-cross-check/generate.py           recompute everything, compare with
                                                                   vectors.json (written by
                                                                   scripts/pq-derivation-vectors.ts), write VECTORS.md
    python3 assets/pq-derivation-cross-check/generate.py --check   compare only, also check VECTORS.md is fresh
"""

import hashlib
import hmac
import importlib.util
import json
import os
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors.json")
MD = os.path.join(HERE, "VECTORS.md")

_spec = importlib.util.spec_from_file_location("oracle", os.path.join(HERE, "..", "slip0027-stealth", "oracle.py"))
oracle = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(oracle)

N = oracle.N
H = 0x80000000
MASTER_A = "ERC-8441 seed"
COIN_A = 100000060
BT = chr(96)


def ser32(i):
    return i.to_bytes(4, "big")


def a_master(seed, string):
    i = hmac.new(string.encode(), seed, hashlib.sha512).digest()
    return i[:32], i[32:]


def a_child(node, i):
    k, c = node
    if not 0 <= i < H:
        raise ValueError("index must be below 2^31")
    out = hmac.new(c, b"\x00" + k + ser32(H + i), hashlib.sha512).digest()
    return out[:32], out[32:]


def a_child_scalar(node, i):
    k, c = node
    data = b"\x00" + k + ser32(H + i)
    for retries in range(256):
        out = hmac.new(c, data, hashlib.sha512).digest()
        il = out[:32]
        if 1 <= int.from_bytes(il, "big") < N:
            return il, retries
        data = b"\x01" + out[32:] + ser32(H + i)
    raise SystemExit("no valid scalar")


def a_path(seed, string, levels):
    node = a_master(seed, string)
    trail = [node]
    for i in levels:
        node = a_child(node, i)
        trail.append(node)
    return node, trail


def finish(spend, view, d, z):
    ek = oracle.mlkem768_ek(d + z)
    spk, vpk = oracle.compressed(spend), oracle.compressed(view)
    meta = spk + vpk + ek
    return {
        "spendingScalar": spend.hex(),
        "viewingScalar": view.hex(),
        "kemD": d.hex(),
        "kemZ": z.hex(),
        "seed8441": (spend + view + d + z).hex(),
        "spendingPublicKey": spk.hex(),
        "viewingPublicKey": vpk.hex(),
        "encapsulationKeySha256": hashlib.sha256(ek).hexdigest(),
        "metaAddressLength": len(meta),
        "metaAddressKeccak256": oracle.keccak256(meta).hex(),
        "metaAddress": "st:eth:0x" + meta.hex(),
    }


def path_a(seed, account, index, string=MASTER_A, coin=COIN_A):
    levels = [44, coin, account, 0, index]
    idx, trail = a_path(seed, string, levels)
    spend, r1 = a_child_scalar(idx, 0)
    view_node = a_child(idx, 1)
    view, r2 = a_child_scalar(view_node, 0)
    d = a_child(view_node, 1)[0]
    z = a_child(view_node, 2)[0]
    names = ["m", "44'", "%d'" % coin, "%d'" % account, "0'", "%d'" % index]
    out = {
        "path": "/".join(names),
        "intermediate": [{"node": "/".join(names[: j + 1]), "k": n[0].hex(), "c": n[1].hex()} for j, n in enumerate(trail)],
        "viewingNode": {"node": "/".join(names) + "/1'", "k": view_node[0].hex(), "c": view_node[1].hex()},
        "retries": {"spending": r1, "viewing": r2},
    }
    out.update(finish(spend, view, d, z))
    return out


def path_b(seed, account, index):
    ctx = [oracle.FIRST, "60", str(account), "erc-8441", str(index)]
    spend, r1, p_spend = oracle.scalar(seed, ctx + ["spend", "secp256k1", "sk"])
    view, r2, p_view = oracle.scalar(seed, ctx + ["view", "secp256k1", "sk"])
    d = oracle.key(seed, ctx + ["view", "ML-KEM-768", "d"])
    z = oracle.key(seed, ctx + ["view", "ML-KEM-768", "z"])
    out = {
        "paths": {
            "viewIndexNode": ["m"] + ctx + ["view"],
            "spendingScalar": ["m"] + p_spend,
            "viewingScalar": ["m"] + p_view,
            "kemD": ["m"] + ctx + ["view", "ML-KEM-768", "d"],
            "kemZ": ["m"] + ctx + ["view", "ML-KEM-768", "z"],
        },
        "intermediate": {
            "slip21MasterNode": oracle.master_node(seed).hex(),
            "viewIndexNode": oracle.node_at(seed, ctx + ["view"]).hex(),
        },
        "retries": {"spending": r1, "viewing": r2},
    }
    out.update(finish(spend, view, d, z))
    return out


def engine_checks():
    s10 = bytes(range(16))
    node, trail = a_path(s10, "ed25519 seed", [0, 1, 2, 2, 1000000000])
    want = [
        "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
        "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
        "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
        "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
        "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
        "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
    ]
    if [n[0].hex() for n in trail] != want or trail[0][1].hex() != "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb":
        raise SystemExit("SLIP-0010 ed25519 vector 1 mismatch")
    if zlib.crc32(b"leanSPHINCS") != 1272979177:
        raise SystemExit("CRC-32 check failed")
    a24 = " ".join(["abandon"] * 23 + ["art"])
    glory = "glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin"

    def s(ph, pw, a, i):
        return a_path(oracle.bip39_seed(ph, pw), "leanSPHINCS seed", [44, 1272979177, a, 0, i])[0][0].hex()

    lean = [
        (s(a24, "", 0, 0), "ad9076460962590fbd4e39a37898910797be2eec6f54bbb63e0e3ade003e9b31"),
        (s(a24, "", 1, 0), "d3ff20db0ed8319c0eaa183ec5169744c8424efc875833f4313415ff9cc830cc"),
        (s(a24, "", 0, 1), "24d62e53ffc5d114eb1e59cba841cb93432db4b6ba1bb31b0074367e138dd54f"),
        (s(a24, "TREZOR", 0, 0), "96ebd446be37f3131aad58b8ff136d0b759ad3cbc4bb4b21b0ab5d066c9545e7"),
        (s(glory, "", 0, 0), "5a7ecca605dd48c236fd92467a693b12faa2914f8a649392cedd7db27b0306a5"),
    ]
    if any(g != w for g, w in lean):
        raise SystemExit("lean-sphincs PR 117 vector mismatch")
    up = oracle.upstream_checks()
    return {
        "slip0010Ed25519Vector1": "6 of 6 private keys and the master chain code match (hardened engine of path A)",
        "leanSphincsPr117": "5 of 5 S values of section 6 match (path A engine with \"leanSPHINCS seed\" and 1272979177)",
        "pythonOnly_slip0021Example": up["slip0021Example"],
        "pythonOnly_slip0027Vectors": up["slip0027Vectors"],
    }


def compare(name, mine, theirs, tally):
    for k, v in mine.items():
        if k not in theirs:
            raise SystemExit("%s: field %s missing in vectors.json" % (name, k))
        t = theirs[k]
        if isinstance(v, str) and isinstance(t, str):
            ok = v.lower() == t.lower()
        else:
            ok = v == t
        if not ok:
            raise SystemExit("%s: field %s differs between implementations" % (name, k))
        tally[k] = tally.get(k, 0) + 1


def short(h, n=16):
    return h[:n] + "..."


def q(s):
    return BT + s + BT


def markdown(v, checks, tally):
    F = BT * 3
    L = []
    L.append("# ERC-8441 meta-address from a BIP-39 seed: cross-check vectors for two PQ derivation paths")
    L.append("")
    L.append("Status: " + v["status"] + ".")
    L.append("")
    L.append("Generated by " + q("node scripts/pq-derivation-vectors.ts") + " (erc8441-ts, @noble, @scure) and recomputed by " + q("python3 assets/pq-derivation-cross-check/generate.py") + " (hashlib, hmac, cryptography, openssl ML-KEM-768). Every value under " + q("cases") + " in " + q("vectors.json") + " matches in both implementations. Full values, including private keys of these public test mnemonics, are in " + q("vectors.json") + ".")
    L.append("")
    L.append("## Path A: SLIP-0010, hardened only, own master key string")
    L.append("")
    L.append("Shape of ethereum/lean-sphincs PR 117 (head ec79e470), applied to ERC-8441:")
    L.append("")
    L.append(F)
    L.append("I     = HMAC-SHA512(key = \"ERC-8441 seed\", data = B)          k = I[0..32), c = I[32..64)")
    L.append("child = HMAC-SHA512(key = c, data = 0x00 || k || ser32(2^31 + i))")
    L.append("index node = m / 44' / 100000060' / account' / 0' / index'")
    L.append("spending   = index'/0'            (IL as scalar, SLIP-0010 secp256k1 retry if out of range)")
    L.append("view node  = index'/1'            (k || c handed to a scanner)")
    L.append("viewing_ec = view/0'   d = view/1'   z = view/2'")
    L.append(F)
    L.append("")
    L.append("## Path B: SLIP-0027 (SLIP-0021 nodes), scheme below account")
    L.append("")
    L.append(F)
    L.append("m / \"SLIP-9999\" / \"60\" / account / \"erc-8441\" / index / role / scheme label / input label")
    L.append("spending   = .../index/spend/secp256k1/sk")
    L.append("viewing_ec = .../index/view/secp256k1/sk")
    L.append("d, z       = .../index/view/ML-KEM-768/d and /z")
    L.append("view node  = .../index/view       (64-byte SLIP-0021 node handed to a scanner)")
    L.append(F)
    L.append("")
    L.append("Both: " + q("seed_8441 = spending || viewing_ec || d || z") + " through ERC-8441 section 2.1, meta-address = spending_pk || viewing_pk_ec || ek, 1250 bytes.")
    L.append("")
    L.append("## Engine checks against published vectors")
    L.append("")
    for k, s in checks.items():
        L.append("- " + k + ": " + s)
    L.append("")
    L.append("## Cases (account 0, index 0)")
    L.append("")
    L.append("| case | words | passphrase | path | spending pk | viewing pk | sha256(ek) | keccak256(meta-address) |")
    L.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for c in v["cases"]:
        for p in ("pathA", "pathB"):
            x = c[p]
            L.append("| %s | %d | %s | %s | %s | %s | %s | %s |" % (
                c["id"], c["words"], c["passphrase"] or "(none)", p[-1],
                short(x["spendingPublicKey"], 18), short(x["viewingPublicKey"], 18),
                short(x["encapsulationKeySha256"]), short(x["metaAddressKeccak256"])))
    L.append("")
    L.append("## What matched across the two implementations")
    L.append("")
    L.append("| field | cases x paths matched |")
    L.append("| --- | --- |")
    for k in sorted(tally):
        L.append("| %s | %d |" % (k, tally[k]))
    L.append("")
    rb = v["recoveryBreak"]
    L.append("## Recovery break")
    L.append("")
    L.append("Same phrase (" + q(rb["mnemonic"]) + "), account 0, index 0:")
    L.append("")
    for k, h in rb["metaAddressKeccak256"].items():
        L.append("- %s: keccak256(meta-address) %s" % (k, h))
    L.append("")
    p = rb["payment"]
    L.append("A payment sent to the path A meta-address (stealth address %s, view tag %d) is found by the path A keys: %s; by path A with coin type 60: %s; by path B: %s. No step fails or warns: every 32-byte value is a valid node, so a wallet that restores under the other convention gets a well formed meta-address with zero history and silently misses the funds. (Payment and scan: erc8441-ts only; the three meta-address hashes are checked by both implementations.)" % (
        p["stealthAddress"], p["viewTag"], str(p["foundByPathA"]).lower(), str(p["foundByPathA_coinType60"]).lower(), str(p["foundByPathB"]).lower()))
    L.append("")
    L.append("## Choices made where the specs leave a gap")
    L.append("")
    for a in AMBIGUITIES:
        L.append("- " + a.replace("@", BT))
    L.append("")
    return "\n".join(L)


AMBIGUITIES = [
    "Path A master key string @ERC-8441 seed@: PR 117 defines only @leanSPHINCS seed@ and says another scheme MUST take its own string; Nico's comment on PR 117 suggests \"<name of the scheme> seed\".",
    "Path A coin type 100000060: suggested in a PR 117 review comment (written there as @10000000 + 60@, which is 10000060, and as 100000060; we use 100000060). PR 117 itself uses 1272979177 = CRC-32(\"leanSPHINCS\"). CRC-32(\"ERC-8441\") = 4236318406 is above 2^31 and cannot be a hardened index, so the CRC-32 rule does not carry over to ERC-8441 without a reduction. SatoshiLabs closed slips 2133 and suggest coin type 60 with a separate scheme level; path A with 60 is in the recovery-break section.",
    "Path A depth: PR 117 rule 1 fixes exactly five levels for leanSPHINCS. ERC-8441 needs four inputs and a viewing node that excludes the spending key, so path A adds @role'@ (and @input'@ below the viewing node) under @index'@.",
    "Path A secp256k1 scalars: PR 117 uses k as is (any 32 bytes are valid). For secp256k1 we use IL directly and, if IL is 0 or >= n, SLIP-0010's secp256k1 retry I = HMAC-SHA512(c, 0x01 || IR || ser32(i)). Not hit by any case.",
    "Path A word count: PR 117 rule 5 requires 24 words for leanSPHINCS. Two cases have 12 words; they are included because wallets ship 12-word phrases. Path B (SLIP-0027) has no word-count rule.",
    "Path B first label @SLIP-9999@: the SLIP-0027 example placeholder; Andrew Kozlik (slips issue 2134, 16 Dec) plans a SLIP number here. Not settled.",
    "Path B secp256k1 row: SLIP-0027 has no secp256k1 scheme label or input label yet; @secp256k1@ / @sk@ and the retry labels @1@, @2@, ... are provisional.",
    "Path B role above scheme label (@view/ML-KEM-768/d@): SLIP-0027 recommends the scheme label above key-pair labels but its rationale 4 allows this order when one node is handed to another party (the scanner). The 16 Dec SLIP template in issue 2134 (@account / <script type> / <scheme label> / ...@) does not yet say where an index and a role go for an account-based chain.",
    "Path B script type @erc-8441@ below the account: per SatoshiLabs in issue 2134; label text not settled.",
    "ML-KEM-768 seed order @d || z@ (FIPS 203 KeyGen_internal), the order of the SLIP-0027 registry labels and of OpenSSL hexseed.",
]


def main():
    with open(VECTORS) as f:
        v = json.load(f)
    checks = engine_checks()
    for k in ("slip0010Ed25519Vector1", "leanSphincsPr117"):
        if checks[k] != v["engineChecks"][k]:
            raise SystemExit("engine check text differs")
    tally = {}
    for c in v["cases"]:
        seed = oracle.bip39_seed(c["mnemonic"], c["passphrase"])
        if seed.hex() != c["bip39Seed"]:
            raise SystemExit("BIP-39 seed differs: " + c["id"])
        tally["bip39Seed"] = tally.get("bip39Seed", 0) + 2
        compare(c["id"] + "/pathA", path_a(seed, c["account"], c["index"]), c["pathA"], tally)
        compare(c["id"] + "/pathB", path_b(seed, c["account"], c["index"]), c["pathB"], tally)
    rb = v["recoveryBreak"]
    seed = oracle.bip39_seed(v["cases"][0]["mnemonic"], v["cases"][0]["passphrase"])
    mine = {
        "pathA": path_a(seed, 0, 0)["metaAddressKeccak256"],
        "pathA_coinType60": path_a(seed, 0, 0, coin=60)["metaAddressKeccak256"],
        "pathB": path_b(seed, 0, 0)["metaAddressKeccak256"],
    }
    if mine != rb["metaAddressKeccak256"] or len(set(mine.values())) != 3:
        raise SystemExit("recovery-break hashes differ")
    md = markdown(v, checks, tally) + "\n"
    if "--check" in sys.argv:
        with open(MD) as f:
            if f.read() != md:
                raise SystemExit("VECTORS.md differs from a fresh generation")
    else:
        with open(MD, "w") as f:
            f.write(md)
    total = sum(tally.values())
    print("python and erc8441-ts agree: %d field comparisons over %d cases x 2 paths, recovery-break hashes agree" % (total, len(v["cases"])))
    for k in sorted(tally):
        print("  %-24s %d" % (k, tally[k]))


if __name__ == "__main__":
    main()
