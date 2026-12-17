import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';

import {
  decodeMetaAddress,
  slip0027IntegerLabel,
  slip0027StealthFromPhrase,
  slip0027TrackingKeyFromViewNodeData,
  slip0027ViewIndexNodeFromPhrase,
  slip21Key,
  slip21NodeAt,
  StealthError,
} from '../src/index.ts';
import { slip0027MasterSecretFromPhrase } from '../src/slip0027.ts';

type Case = {
  description: string;
  mnemonic: string;
  passphrase: string;
  account: number;
  index: number;
  seed: string;
  viewIndexNode: string;
  spendingScalar: string;
  viewingScalar: string;
  kemD: string;
  kemZ: string;
  seed8441: string;
  spendingPublicKey: string;
  viewingPublicKey: string;
  encapsulationKeySha256: string;
  metaAddressLength: number;
  metaAddressKeccak256: string;
};

const V = JSON.parse(readFileSync(new URL('../assets/slip0027-stealth/vectors.json', import.meta.url), 'utf8')) as {
  status: string;
  cases: Case[];
};

const hex = (b: Uint8Array): string => bytesToHex(b);

describe('SLIP-0027 nodes against the published SLIP-0021 example', () => {
  const s = slip0027MasterSecretFromPhrase(Array(12).fill('all').join(' '));

  it('matches the four keys of the SLIP-0021 example', () => {
    expect(hex(slip21Key(slip21NodeAt(s, [])))).toBe('dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756');
    expect(hex(slip21Key(slip21NodeAt(s, ['SLIP-0021'])))).toBe('1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d');
    expect(hex(slip21Key(slip21NodeAt(s, ['SLIP-0021', 'Master encryption key'])))).toBe('ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde');
    expect(hex(slip21Key(slip21NodeAt(s, ['SLIP-0021', 'Authentication key'])))).toBe('47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6');
  });

  it('encodes integer labels as shortest decimal ASCII', () => {
    expect(slip0027IntegerLabel(0)).toBe('0');
    expect(slip0027IntegerLabel(2147483648)).toBe('2147483648');
    expect(() => slip0027IntegerLabel(-1)).toThrow(StealthError);
  });
});

describe('EXPERIMENTAL scheme 3 meta-address via SLIP-0027 (provisional vectors)', () => {
  it('is marked provisional', () => {
    expect(V.status).toMatch(/provisional/);
    expect(V.cases).toHaveLength(5);
  });

  it('refuses to derive without the explicit experimental flag', () => {
    const phrase = V.cases[0]!.mnemonic;
    // @ts-expect-error the flag is required by the type
    expect(() => slip0027StealthFromPhrase(phrase, {})).toThrow(StealthError);
    expect(() => slip0027StealthFromPhrase(phrase, { experimental: false as unknown as true })).toThrow(StealthError);
  });

  for (const c of V.cases) {
    it(`matches the Python and openssl oracle: ${c.description}`, () => {
      const r = slip0027StealthFromPhrase(c.mnemonic, {
        experimental: true,
        passphrase: c.passphrase,
        account: c.account,
        index: c.index,
      });
      const meta = decodeMetaAddress(r.metaAddress);

      expect(hex(slip0027MasterSecretFromPhrase(c.mnemonic, c.passphrase))).toBe(c.seed);
      expect(hex(r.spendingScalar)).toBe(c.spendingScalar);
      expect(hex(r.viewingScalar)).toBe(c.viewingScalar);
      expect(hex(r.kemSeed)).toBe(c.kemD + c.kemZ);
      expect(hex(r.seed8441)).toBe(c.seed8441);
      expect(hex(r.viewIndexNode)).toBe(c.viewIndexNode);
      expect(hex(meta.spendingPublicKey)).toBe(c.spendingPublicKey);
      expect(hex(meta.viewingPublicKey)).toBe(c.viewingPublicKey);
      expect(hex(sha256(meta.encapsulationKey))).toBe(c.encapsulationKeySha256);
      expect(r.metaAddress).toHaveLength(c.metaAddressLength);
      expect(hex(keccak_256(r.metaAddress))).toBe(c.metaAddressKeccak256);
      expect(r.status).toMatch(/provisional/);
    });

    it(`the viewing index node alone gives the tracking key: ${c.description}`, () => {
      const opts = { experimental: true as const, passphrase: c.passphrase, account: c.account, index: c.index };
      const r = slip0027StealthFromPhrase(c.mnemonic, opts);
      const node = slip0027ViewIndexNodeFromPhrase(c.mnemonic, opts);
      const t = slip0027TrackingKeyFromViewNodeData(node, opts);

      expect(hex(node)).toBe(c.viewIndexNode);
      expect(hex(t.trackingKey)).toBe(hex(r.trackingKey));
      expect(hex(t.trackingKey)).toBe(c.viewingScalar + c.kemD + c.kemZ);
    });
  }

  it('different indexes, accounts and passphrases give different meta-addresses', () => {
    const hashes = V.cases.map((c) => c.metaAddressKeccak256);

    expect(new Set(hashes).size).toBe(hashes.length);
  });
});
