#!/usr/bin/env python3
"""Independent check of tests/vectors/create2-bootstrap.json.

Python standard library plus `openssl dgst -keccak-256` (OpenSSL 3.2 or later). It shares no code
with the TypeScript generator: it assembles the initcode again from the opcode bytes, hashes it with
OpenSSL's Keccak-256, and recomputes the CREATE2 address, the deposited code and the storage word.

Usage: python3 scripts/create2-bootstrap-oracle.py tests/vectors/create2-bootstrap.json
"""
import json, subprocess, sys


def keccak(data: bytes) -> bytes:
    out = subprocess.run(["openssl", "dgst", "-keccak-256", "-binary"], input=data, capture_output=True, check=True).stdout
    assert len(out) == 32, "openssl has no KECCAK-256"
    return out


def unhex(h: str) -> bytes:
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
v = json.load(open(sys.argv[1]))
stealth, delegate, factory, salt = (unhex(v["payment"]["stealthAddress"]), unhex(v["delegate"]), unhex(v["factory"]), unhex(v["salt"]))
assert len(stealth) == len(delegate) == len(factory) == 20 and len(salt) == 32

initcode = b"\x73" + stealth + b"\x60\x00\x55" + b"\x73" + delegate + b"\xa7"
checks = {
    "initcode": "0x" + initcode.hex(),
    "initcodeHash": "0x" + keccak(initcode).hex(),
    "create2Address": "0x" + keccak(b"\xff" + factory + salt + keccak(initcode))[12:].hex(),
    "depositedCode": "0xef0101" + delegate.hex(),
}
bad = [k for k, want in checks.items() if v[k].lower() != want]
if v["storage"]["0x0"].lower() != "0x" + stealth.rjust(32, b"\0").hex():
    bad.append("storage")
for k, want in checks.items():
    print(f"{k}: {want}")
print("oracle: all fields agree" if not bad else f"oracle: MISMATCH in {', '.join(bad)}")
sys.exit(1 if bad else 0)
