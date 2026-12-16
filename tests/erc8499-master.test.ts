import { expand } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { slh_dsa_sha2_128s, slh_dsa_sha2_192s, slh_dsa_shake_128f, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import {
  erc8499AppSecret,
  erc8499Fingerprint,
  erc8499Info,
  erc8499RandomRoot,
  erc8499Root,
  erc8499StatelessSeed,
  erc8499SubRoot,
} from '../src/index.ts';

// Cross-test against the ERC-8499 Test Cases as merged with sub-roots (ethereum/ERCs PR 2370,
// head 2f158bcd / merge 5653da1b). Every seed and secret is under the sub-root slip44:60.
const MAX = 2 ** 32 - 1;
const abandon = Array(23).fill('abandon').join(' ') + ' art';

const cases = [
  {
    R: erc8499Root(abandon, ''),
    K: '99961f5f5b52040fab6346b0411fb55c222625c16216dc0af03972f65f8aa31ce058d927ede2ce15a4551a95fcc43bd8faa33d9e081aaa9c0ae26ce05381b3da',
    fp: 'aa1ad82d',
    sl0: 'c20922e8913e3aa901dc7a1519ca4be49160aa36f61f0b7e9c3c68a16df60163',
    sl1: '40656543f67a469ae218bcd1a6e4c7f01277e504a59ef60f6bb59529c4688a82',
    app0: 'fc40b85c85a3e541dd015ef4fc581e9b967269207b112318ad943d87a1ac2740',
  },
  {
    R: erc8499Root(abandon, 'TREZOR'),
    K: '8d4f67a0c60ce63cf5a3e2d9a400015c59b0bf54af58e805f272bd37999246946f15e6edec5c773221ac8a24a9a3c65b8d13b6c2fb342da78134dc693f699b56',
    fp: '487ce5e2',
    sl0: '4db14aaad09c51d6f7071097048d659310241bda734335b1bac91444837a4e19',
    sl1: '058d546181dc02c824bad485b7bf5b0e98086180b0017ab45c90e8eec8a5490b',
    app0: '56db51a3fd756ac9b5e22af2e3283312d6a1782dad8d5803d4712f84295b0154',
  },
  {
    R: erc8499Root('legal winner thank year wave sausage worth useful legal winner thank yellow', 'TREZOR'),
    K: '2f269fc00abd8560ca866958c30f3a4c3cb08cbc7b65b64b0fedcecfc0fef48c41ec27e4998f52fca730ae07d0921159a22b791c613c373d96c6c05f3c2c91c9',
    fp: 'dd7cf8c6',
    sl0: '45069f570334098e7162983aaa3956e16e42d07eb5537d8796937fe381e3f01c',
    sl1: '16617b12925265edc6fd9ea4e028db773fc8f20d3de32ca580a23ed074d040d9',
    app0: '7abea034b3bb7bcfe25167cf83dfa2c4e42ca6bf25875baed7ccba1cb48041f2',
  },
];

describe('ERC-8499 Test Cases at ERCs PR 2370 merge (sub-roots)', () => {
  it('sub-root, fingerprint, stateless seeds and app secrets for the three phrases', () => {
    for (const c of cases) {
      const K = erc8499SubRoot(c.R, 'slip44:60');
      expect(bytesToHex(K)).toBe(c.K);
      expect(erc8499Fingerprint(K)).toBe(c.fp);
      expect(bytesToHex(erc8499StatelessSeed(K, 'example.org/stateless/v1', 32, 0))).toBe(c.sl0);
      expect(bytesToHex(erc8499StatelessSeed(K, 'example.org/stateless/v1', 32, 1))).toBe(c.sl1);
      expect(bytesToHex(erc8499AppSecret(K, 'example.app.gas'))).toBe(c.app0);
    }
  });

  it('random root at max account', () => {
    const R = erc8499RandomRoot(hexToBytes('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'));
    expect(bytesToHex(R)).toBe('719bbea6f6e3bec595afff3dccc8558972a4aa4893a654ce6b793616eab6f3d5c18887c81e3a4009c5488c1070b86a65e6bb32279473b8d8a21548e8d02fc07a');
    const K = erc8499SubRoot(R, 'slip44:60');
    expect(bytesToHex(K)).toBe('1d3cca3dc125d50f6fa929a8383497d36ae741e41c5751249914b34a186a3af478f7262f22079c6e13a7f51b488c2ded086d62dcbaa9fc1febe86563b0a64894');
    expect(bytesToHex(erc8499StatelessSeed(K, 'example.org/stateless/v1', 32, MAX))).toBe('7aab6048e4435735acf7fa96b6fc883ddd839b0d5300d80b8d57f4e61d66d692');
    expect(bytesToHex(erc8499AppSecret(K, 'example.app.gas', MAX))).toBe('705800123d6d38566da63453123afc90a214e8a477cf6b6ff7538bd39587987c');
  });

  it('four SLH-DSA key types under slip44:60, and the fingerprint aa1ad82d (not the earlier SHA-256 of the 128s pk)', () => {
    const K = erc8499SubRoot(cases[0]!.R, 'slip44:60');
    const types = [
      ['SLH-DSA-SHA2-128s', 48, slh_dsa_sha2_128s, '4c89425b5d1703b7dd6a4a33907769279a5aa28eb7cf4457bf5d2e7ede6bf0c7'],
      ['SLH-DSA-SHA2-192s', 72, slh_dsa_sha2_192s, '893945acfc52bb0093f3332dd6389a2271b9f1ff28e12cac2a1d4255e24f0dcaeb1976ae0bbf20cdd44296aa0c97b20c'],
      ['SLH-DSA-SHAKE-256s', 96, slh_dsa_shake_256s, '23a28171c4b254ee917a109cc56f6d4dc78c312cd21350238c5f8ffa34f92126fe7cec2c97029c5878b36621b57c6c42a076281c0656c118d9f7b6124bfb29b1'],
      ['SLH-DSA-SHAKE-128f', 48, slh_dsa_shake_128f, '85c956d5f315251ff74d2c0dcfe0df73fb0ad62a5253a510d0fa6a5176857d7a'],
    ] as const;
    for (const [name, L, alg, pk] of types) {
      const s = expand(sha512, K, erc8499Info(1, 0, L, utf8ToBytes(name)), L);
      expect(bytesToHex(alg.keygen(s).publicKey), name).toBe(pk);
    }
    expect(erc8499Fingerprint(K)).toBe('aa1ad82d');
  });
});
