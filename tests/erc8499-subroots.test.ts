import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { slh_dsa_sha2_128s, slh_dsa_sha2_192s, slh_dsa_shake_128f, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import {
  erc8499AppSecret,
  erc8499RandomRoot,
  erc8499Root,
  erc8499StatelessSeed,
  erc8499SubRoot,
  erc8499SubRootInfo,
  ERC8499_EVM_CHAIN_LABEL,
  isErc8499ChainLabel,
  StealthError,
} from '../src/index.ts';

// Sub-roots as proposed in ethereum/ERCs PR 2370 (draft). Values copied from the PR at a6e9dd99.
const V = JSON.parse(readFileSync(new URL('./vectors/erc8499-subroots.json', import.meta.url), 'utf8'));
const hex = (b: Uint8Array): string => toHex(b).slice(2);
const ALG = { 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s, 'SLH-DSA-SHA2-192s': slh_dsa_sha2_192s, 'SLH-DSA-SHAKE-256s': slh_dsa_shake_256s, 'SLH-DSA-SHAKE-128f': slh_dsa_shake_128f } as const;

describe('ERC-8499 sub-roots (ERCs PR 2370 draft vectors)', () => {
  it('info of the sub-root slip44:60 is the 13 bytes in the PR', () => {
    expect(hex(erc8499SubRootInfo(ERC8499_EVM_CHAIN_LABEL))).toBe(V.subRootInfoSlip44_60);
  });

  for (const c of V.cases) {
    it(`${c.mnemonic.split(' ')[0]}… passphrase "${c.passphrase}": sub-root, stateless seeds, app secrets`, () => {
      const R = erc8499Root(c.mnemonic, c.passphrase);
      expect(hex(R)).toBe(c.R);
      const K = erc8499SubRoot(R, 'slip44:60');
      expect(hex(K)).toBe(c.subRoot60);
      expect(hex(erc8499StatelessSeed(K, V.statelessKeyType, 32, 0))).toBe(c.stateless0);
      expect(hex(erc8499StatelessSeed(K, V.statelessKeyType, 32, 1))).toBe(c.stateless1);
      expect(hex(erc8499AppSecret(K, V.appLabel, 0, 32))).toBe(c.appSecret0);
      if (c.appSecretL48) expect(hex(erc8499AppSecret(K, V.appLabel, 0, 48))).toBe(c.appSecretL48);
    });
  }

  it('random root, max account', () => {
    const K = erc8499SubRoot(erc8499RandomRoot(fromHex(V.random.ikm)), 'slip44:60');
    expect(hex(K)).toBe(V.random.subRoot60);
    expect(hex(erc8499StatelessSeed(K, V.statelessKeyType, 32, 0xffff_ffff))).toBe(V.random.statelessMaxAccount);
    expect(hex(erc8499AppSecret(K, V.appLabel, 0xffff_ffff))).toBe(V.random.appSecretMaxAccount);
  });

  it('slip44:0 and a nested sub-root, each with a stateless seed', () => {
    const R = erc8499Root(V.cases[0].mnemonic);
    const btc = erc8499SubRoot(R, 'slip44:0');
    expect(hex(btc)).toBe(V.moreSubRoots.slip44_0);
    expect(hex(erc8499StatelessSeed(btc, V.statelessKeyType, 32))).toBe(V.moreSubRoots.slip44_0Stateless0);
    const nested = erc8499SubRoot(erc8499SubRoot(R, 'slip44:60'), V.moreSubRoots.nestedLabel, false);
    expect(hex(nested)).toBe(V.moreSubRoots.nested);
    expect(hex(erc8499StatelessSeed(nested, V.statelessKeyType, 32))).toBe(V.moreSubRoots.nestedStateless0);
  });

  it('four SLH-DSA public keys under slip44:60 and the fingerprint bfa2d783', () => {
    const K = erc8499SubRoot(erc8499Root(V.cases[0].mnemonic), 'slip44:60');
    for (const [name, L, pk] of V.slhDsa as [keyof typeof ALG, number, string][]) {
      expect(hex(ALG[name].keygen(erc8499StatelessSeed(K, name, L)).publicKey), name).toBe(pk);
    }
    expect(hex(sha256(fromHex(V.slhDsa[0][2])).slice(0, 4))).toBe(V.fingerprint);
  });

  it('rejects the labels the PR lists, a chain label below a sub-root, and a short parent', () => {
    const R = erc8499Root(V.cases[0].mnemonic);
    for (const l of V.rejectLabels) expect(() => erc8499SubRoot(R, l), JSON.stringify(l)).toThrow(StealthError);
    expect(erc8499SubRoot(R, 'a'.repeat(250) + '/bcde')).toHaveLength(64); // 255 bytes is the longest label
    expect(() => erc8499SubRoot(erc8499SubRoot(R, 'slip44:60'), 'slip44:0', false)).toThrow(StealthError);
    expect(() => erc8499SubRoot(new Uint8Array(63), 'slip44:60')).toThrow(StealthError);
    expect(isErc8499ChainLabel('slip44:2147483647')).toBe(true);
  });

  it('ERC-8543 E under the agreed sub-root erc-8543/registry (PR 2313 discussion), and the earlier E from the root', () => {
    const R = erc8499Root(V.cases[0].mnemonic);
    const K = erc8499SubRoot(R, V.erc8543E.subRootLabel);
    expect(hex(K)).toBe(V.erc8543E.subRoot);
    expect(hex(erc8499AppSecret(K, V.erc8543E.appLabel))).toBe(V.erc8543E.E);
    expect(hex(erc8499AppSecret(R, V.erc8543E.appLabel))).toBe(V.erc8543E.EFromRoot);
  });
});
