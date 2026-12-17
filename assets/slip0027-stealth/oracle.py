#!/usr/bin/env python3
"""Deterministic generator and independent oracle for the experimental SLIP-0027 scheme 3 vectors.

PROVISIONAL until the SLIP-0027 first label and the secp256k1 registry row settle.

Path 1 (this file): SLIP-0021 nodes with hmac from the Python standard library, BIP-39 seed with
hashlib.pbkdf2_hmac, secp256k1 public keys with the cryptography package (OpenSSL), ML-KEM-768
key generation from d || z with the openssl CLI (OpenSSL 3.5, hexseed).
Path 2: erc8441-ts (src/slip0027-stealth.ts, @noble libraries), checked by
tests/slip0027-stealth.test.ts against the JSON this script writes.

Usage:
    python3 assets/slip0027-stealth/oracle.py            print vectors JSON
    python3 assets/slip0027-stealth/oracle.py --check    compare with the committed JSON
"""

import hashlib
import hmac
import json
import os
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors.json")
SOURCES = os.path.join(HERE, "sources")

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
STATUS = "provisional until the SLIP-0027 first label and the secp256k1 row settle"
FIRST = "SLIP-9999"


def bip39_seed(mnemonic, passphrase=""):
    m = " ".join(mnemonic.split())
    return hashlib.pbkdf2_hmac("sha512", m.encode(), ("mnemonic" + passphrase).encode(), 2048)


def master_node(secret):
    return hmac.new(b"Symmetric key seed", secret, hashlib.sha512).digest()


def child(node, label):
    return hmac.new(node[:32], b"\x00" + label.encode(), hashlib.sha512).digest()


def node_at(secret, labels):
    node = master_node(secret)
    for label in labels:
        node = child(node, label)
    return node


def key(secret, labels, length=32):
    return node_at(secret, labels)[32:32 + length]


def compressed(scalar_bytes):
    k = int.from_bytes(scalar_bytes, "big")
    pub = ec.derive_private_key(k, ec.SECP256K1()).public_key().public_numbers()
    return bytes([2 + (pub.y & 1)]) + pub.x.to_bytes(32, "big")


def scalar(secret, base):
    retry = 0
    while True:
        path = base if retry == 0 else base + [str(retry)]
        v = key(secret, path)
        if 1 <= int.from_bytes(v, "big") < N:
            return v, retry, path
        retry += 1


def mlkem768_ek(seed64):
    der = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed64.hex(), "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    pem_pub = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=der, check=True, capture_output=True,
    ).stdout
    ek = pem_pub[-1184:]
    if len(ek) != 1184:
        raise SystemExit("unexpected ML-KEM-768 public key length")
    return ek


def keccak256(data):
    # Keccak-256 (not SHA3-256): pure Python, for the meta-address hash only.
    rc = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
          0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    mask = (1 << 64) - 1

    def rol(x, n):
        return ((x << n) | (x >> (64 - n))) & mask if n else x

    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg += b"\x00"
    msg[-1] |= 0x80
    st = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            st[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        for rnd in range(24):
            c = [st[x][0] ^ st[x][1] ^ st[x][2] ^ st[x][3] ^ st[x][4] for x in range(5)]
            dd = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            st = [[st[x][y] ^ dd[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(st[x][y], rot[x][y])
            st = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            st[0][0] ^= rc[rnd]
    out = b"".join(st[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def case(desc, mnemonic, passphrase="", account=0, index=0, first=FIRST):
    s = bip39_seed(mnemonic, passphrase)
    ctx = [first, "60", str(account), "erc-8441", str(index)]
    spend, r1, p_spend = scalar(s, ctx + ["spend", "secp256k1", "sk"])
    view, r2, p_view = scalar(s, ctx + ["view", "secp256k1", "sk"])
    d = key(s, ctx + ["view", "ML-KEM-768", "d"])
    z = key(s, ctx + ["view", "ML-KEM-768", "z"])
    ek = mlkem768_ek(d + z)
    spk, vpk = compressed(spend), compressed(view)
    meta = spk + vpk + ek
    view_node = node_at(s, ctx + ["view"])
    return {
        "description": desc,
        "mnemonic": mnemonic,
        "passphrase": passphrase,
        "account": account,
        "index": index,
        "seed": s.hex(),
        "paths": {
            "viewIndexNode": ["m"] + ctx + ["view"],
            "spendingScalar": ["m"] + p_spend,
            "viewingScalar": ["m"] + p_view,
            "kemD": ["m"] + ctx + ["view", "ML-KEM-768", "d"],
            "kemZ": ["m"] + ctx + ["view", "ML-KEM-768", "z"],
        },
        "viewIndexNode": view_node.hex(),
        "spendingScalar": spend.hex(),
        "viewingScalar": view.hex(),
        "kemD": d.hex(),
        "kemZ": z.hex(),
        "seed8441": (spend + view + d + z).hex(),
        "spendingPublicKey": spk.hex(),
        "viewingPublicKey": vpk.hex(),
        "encapsulationKeySha256": hashlib.sha256(ek).hexdigest(),
        "metaAddressLength": len(meta),
        "metaAddressKeccak256": keccak256(meta).hex(),
        "retries": {"spending": r1, "viewing": r2},
    }


def upstream_checks():
    out = {}
    v21 = {
        "m": "dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756",
        "m/SLIP-0021": "1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d",
        "m/SLIP-0021/Master encryption key": "ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde",
        "m/SLIP-0021/Authentication key": "47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6",
    }
    s = bip39_seed(" ".join(["all"] * 12))
    got = {
        "m": key(s, []).hex(),
        "m/SLIP-0021": key(s, ["SLIP-0021"]).hex(),
        "m/SLIP-0021/Master encryption key": key(s, ["SLIP-0021", "Master encryption key"]).hex(),
        "m/SLIP-0021/Authentication key": key(s, ["SLIP-0021", "Authentication key"]).hex(),
    }
    if got != v21:
        raise SystemExit("SLIP-0021 example mismatch")
    out["slip0021Example"] = "4 of 4 keys match"
    with open(os.path.join(SOURCES, "slip-0027-vectors.json")) as f:
        vecs = json.load(f)
    checked = 0
    for v in vecs:
        for label, hexval in v["input_values"].items():
            length = len(hexval) // 2
            if key(s, v["path"] + [label], length).hex() != hexval:
                raise SystemExit("SLIP-0027 vector mismatch: " + v["description"])
        if "public_key_hash" in v and v["scheme"] == "ML-KEM-768":
            ek = mlkem768_ek(bytes.fromhex(v["input_values"]["d"] + v["input_values"]["z"]))
            if hashlib.sha256(ek).hexdigest() != v["public_key_hash"]:
                raise SystemExit("SLIP-0027 ML-KEM-768 public key hash mismatch")
        checked += 1
    out["slip0027Vectors"] = f"{checked} of {len(vecs)} vectors match (input values; ML-KEM-768 public key hashes via openssl)"
    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        raise SystemExit("keccak self-test failed")
    return out


def build():
    a12 = " ".join(["abandon"] * 11 + ["about"])
    a24 = " ".join(["abandon"] * 23 + ["art"])
    all12 = " ".join(["all"] * 12)
    return {
        "status": STATUS,
        "experimental": True,
        "spec": {
            "slip0027": "https://github.com/satoshilabs/slips/blob/master/slip-0027.md (059d2025)",
            "slip0021": "https://github.com/satoshilabs/slips/blob/master/slip-0021.md",
            "pathShape": "m / <first label> / 60 / account / erc-8441 / index / role / scheme / input",
            "firstLabel": FIRST,
            "note": "Labels are provisional. ERC-8441 key generation (section 2.1) is unchanged.",
        },
        "upstreamChecks": upstream_checks(),
        "cases": [
            case("abandon x11 about, account 0, index 0", a12),
            case("abandon x11 about, account 0, index 1", a12, index=1),
            case("abandon x11 about, passphrase TREZOR, account 0, index 0", a12, "TREZOR"),
            case("abandon x23 art, account 1, index 0", a24, account=1),
            case("all x12, the SLIP-0027 master secret, account 0, index 0", all12),
        ],
    }


if __name__ == "__main__":
    text = json.dumps(build(), indent=2) + "\n"
    if "--check" in sys.argv:
        with open(VECTORS) as f:
            if f.read() != text:
                raise SystemExit("vectors.json differs from a fresh generation")
        print("vectors.json matches a fresh generation")
    else:
        sys.stdout.write(text)
