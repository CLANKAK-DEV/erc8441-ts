import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import { concatBytes, fromHex, toHex } from '../src/bytes.ts';
import { checksumAddress } from '../src/curve.ts';
import { bindScanner, computeStealthKey, decodeMetaAddress, generateKeys, generateStealthAddress, scanAnnouncement } from '../src/index.ts';
import { acvp, b, section2 } from './vectors.ts';

/**
 * A scheme 3 one-time account born through a CREATE2 factory as an EIP-7851 ECDSA-disabled
 * delegation, after ethereum/EIPs PR 12947 (open), which lets initcode execute SETSELFDELEGATE.
 * The vector is tests/vectors/create2-bootstrap.json; scripts/create2-bootstrap-oracle.py checks
 * it with OpenSSL's Keccak-256 and no code from here.
 */
const path = new URL('./vectors/create2-bootstrap.json', import.meta.url);
const vector = JSON.parse(readFileSync(path, 'utf8')) as {
  payment: { stealthAddress: string; viewTag: number };
  factory: string;
  delegate: string;
  salt: string;
  initcode: string;
  initcodeHash: string;
  create2Address: string;
  depositedCode: string;
  storage: Record<string, string>;
};

/** EIP-1014: keccak256(0xff || sender || salt || keccak256(init_code))[12:]. */
const create2 = (factory: string, salt: string, initcode: Uint8Array): string =>
  toHex(keccak_256(concatBytes(Uint8Array.of(0xff), fromHex(factory), fromHex(salt), keccak_256(initcode))).slice(12));

/** PUSH20 signer, PUSH1 0, SSTORE, PUSH20 delegate, SETSELFDELEGATE (0xa7). */
const initcodeFor = (signer: string, delegate: string): Uint8Array =>
  concatBytes(Uint8Array.of(0x73), fromHex(signer), Uint8Array.of(0x60, 0x00, 0x55, 0x73), fromHex(delegate), Uint8Array.of(0xa7));

describe('CREATE2 bootstrap of a scheme 3 one-time account (EIPs PR 12947)', () => {
  const rows = section2.vectors;
  const keys = generateKeys(b(rows['V3-01'].given.seeds['128']));
  const payment = generateStealthAddress(keys.metaAddress, {
    ephemeralSecretKey: b(rows['V3-04'].given.esk),
    encapsulationRandomness: b(acvp.encapsulation[0]!.m),
  });

  it('the formula gives the EIP-1014 example 0 address', () => {
    expect(checksumAddress(create2(`0x${'00'.repeat(20)}`, `0x${'00'.repeat(32)}`, Uint8Array.of(0x00)))).toBe('0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38');
  });

  it('the signer in the vector is a real payment: the scanner finds it and the one-time key controls it', () => {
    expect(payment.stealthAddress.toLowerCase()).toBe(vector.payment.stealthAddress);
    expect(payment.viewTag).toBe(vector.payment.viewTag);

    const announcement = { stealthAddress: payment.stealthAddress, ephemeralPubKey: payment.ephemeralPubKey, metadata: Uint8Array.of(payment.viewTag) };

    expect(scanAnnouncement(bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress)), announcement)).not.toBeNull();
    expect(computeStealthKey(payment.stealthAddress, payment.ephemeralPubKey, keys.trackingKey, keys.masterKey)).toHaveLength(32);
  });

  it('the initcode is the five instructions, ends in SETSELFDELEGATE and returns no data', () => {
    const code = initcodeFor(vector.payment.stealthAddress, vector.delegate);

    expect(toHex(code)).toBe(vector.initcode);
    expect(code).toHaveLength(46);
    expect(code.at(-1)).toBe(0xa7);
    expect(code.includes(0xf3)).toBe(false); // no RETURN opcode byte: returned data would fail the creation
    expect(toHex(keccak_256(code))).toBe(vector.initcodeHash);
  });

  it('the CREATE2 address and the deposited code match the vector', () => {
    expect(create2(vector.factory, vector.salt, fromHex(vector.initcode))).toBe(vector.create2Address);
    expect(vector.depositedCode).toBe(`0xef0101${vector.delegate.slice(2)}`);
    expect(fromHex(vector.depositedCode)).toHaveLength(23);
    expect(vector.storage['0x0']).toBe(`0x${vector.payment.stealthAddress.slice(2).padStart(64, '0')}`);
  });

  it('the address commits to the signer: another one-time key or another delegate gives another address', () => {
    const other = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: b(rows['V3-04'].given.esk), encapsulationRandomness: new Uint8Array(32).fill(1) });
    const addresses = new Set([
      vector.create2Address,
      create2(vector.factory, vector.salt, initcodeFor(other.stealthAddress, vector.delegate)),
      create2(vector.factory, vector.salt, initcodeFor(vector.payment.stealthAddress, `0x${'11'.repeat(20)}`)),
    ]);

    expect(other.stealthAddress.toLowerCase()).not.toBe(vector.payment.stealthAddress);
    expect(addresses.size).toBe(3);
  });

  it('the generator gives the vector byte for byte', () => {
    const out = execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/create2-bootstrap-vector.ts', import.meta.url))], { encoding: 'utf8' });

    expect(out).toBe(readFileSync(path, 'utf8'));
  });

  // OpenSSL 3.2 or later has KECCAK-256. The CI image may not, so this one runs where it is available.
  const opensslKeccak = spawnSync('openssl', ['dgst', '-keccak-256'], { input: '' }).status === 0;

  it.runIf(opensslKeccak)('the Python and OpenSSL oracle agrees on every field', () => {
    const out = execFileSync('python3', [fileURLToPath(new URL('../scripts/create2-bootstrap-oracle.py', import.meta.url)), fileURLToPath(path)], { encoding: 'utf8' });

    expect(out).toContain('oracle: all fields agree');
  });
});
