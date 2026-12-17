import { readFileSync } from 'node:fs';
import { mnemonicToSeedSync } from '@scure/bip39';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex, utf8ToBytes } from '../src/bytes.ts';
import {
  backupSeedFromPhrase,
  backupSeedFromPhraseLegacy,
  backupSeedFromPhraseSubRoot,
  deriveBackup,
  erc8499AppSecret,
  erc8499Info,
  erc8499RandomRoot,
  erc8499Root,
  erc8499SubRoot,
  ERC8543_E_LABEL,
  normalizePhrase,
  StealthError,
} from '../src/index.ts';

// Merged ERC-8499 (sub-roots, ERCs PR 2370): application secrets come from the sub-root slip44:60, never from R.
const V = JSON.parse(readFileSync(new URL('./vectors/erc8499-merged.json', import.meta.url), 'utf8'));
const L = JSON.parse(readFileSync(new URL('./vectors/erc8499.json', import.meta.url), 'utf8'));
const B = JSON.parse(readFileSync(new URL('./vectors/erc8543-backup.json', import.meta.url), 'utf8'));
const hex = (b: Uint8Array): string => toHex(b).slice(2);

describe('ERC-8499 root and application secrets under the sub-root slip44:60 (merged ERC vectors)', () => {
  for (const c of V.cases) {
    it(`${c.mnemonic.split(' ')[0]}… passphrase "${c.passphrase}"`, () => {
      expect(hex(mnemonicToSeedSync(c.mnemonic, c.passphrase))).toBe(c.S);

      const R = erc8499Root(c.mnemonic, c.passphrase);

      expect(hex(R)).toBe(c.R);
      const K = erc8499SubRoot(R, 'slip44:60');

      expect(hex(erc8499AppSecret(K, V.appLabel, 0, 32))).toBe(c.appSecret0);

      if (c.appSecretL48) {
        const long = erc8499AppSecret(K, V.appLabel, 0, 48);

        expect(hex(long)).toBe(c.appSecretL48);
        expect(hex(long).startsWith(c.appSecret0)).toBe(false);
      }
    });
  }

  it('random root and max account', () => {
    const R = erc8499RandomRoot(fromHex(V.random.ikm));

    expect(hex(R)).toBe(V.random.R);
    expect(hex(erc8499AppSecret(erc8499SubRoot(R, 'slip44:60'), V.appLabel, 0xffff_ffff))).toBe(V.random.appSecretMaxAccount);
  });

  it('info layout of the first stateless seed', () => {
    expect(hex(erc8499Info(0x01, 0, 32, utf8ToBytes('example.org/stateless/v1')))).toBe(L.statelessInfoAccount0);
  });

  it('normalizes what a user types', () => {
    const typed = '  Abandon abandon ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon\tabandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ART ';

    expect(normalizePhrase(typed)).toBe(V.cases[0].mnemonic);
    expect(hex(erc8499Root(typed))).toBe(V.cases[0].R);
  });
});

describe('ERC-8499 rejects (ERC list)', () => {
  const R = erc8499Root(V.cases[0].mnemonic);
  const rejects = (fn: () => unknown): void => {
    expect(fn).toThrow(StealthError);
  };

  it('abandon x24 (checksum fails) and a word outside the list', () => {
    rejects(() => erc8499Root(Array(24).fill('abandon').join(' ')));
    rejects(() => erc8499Root(V.cases[0].mnemonic.replace(/art$/, 'artz')));
  });

  it('IKM under 32 bytes', () => rejects(() => erc8499RandomRoot(new Uint8Array(31))));
  it('empty label and a 256-byte label', () => {
    rejects(() => erc8499AppSecret(R, ''));
    rejects(() => erc8499AppSecret(R, 'a'.repeat(256)));
  });
  it('account 2^32', () => rejects(() => erc8499AppSecret(R, V.appLabel, 2 ** 32)));
  it('lengths 31 and 16321', () => {
    rejects(() => erc8499AppSecret(R, V.appLabel, 0, 31));
    rejects(() => erc8499AppSecret(R, V.appLabel, 0, 16_321));
  });
  it('a root that is not 64 bytes', () => rejects(() => erc8499AppSecret(new Uint8Array(32), V.appLabel)));
});

describe('ERC-8543: E from an existing phrase (ERC-8499)', () => {
  it('matches the ERC-8543 test case with the original (root) derivation', () => {
    expect(ERC8543_E_LABEL).toBe(B.phrase.label);
    expect(toHex(backupSeedFromPhraseLegacy(B.phrase.mnemonic, B.phrase.passphrase))).toBe(B.phrase.E);
  });

  it('the default backupSeedFromPhrase is the original E from the root, as promised on PR 2313', () => {
    expect(toHex(backupSeedFromPhrase(B.phrase.mnemonic, B.phrase.passphrase))).toBe(B.phrase.E);
    expect(toHex(backupSeedFromPhrase(B.phrase.mnemonic, B.phrase.passphrase))).toBe('0x0ae173a017dd593faf18459dab3760d621fc287d88d613b5aaf6b10130bec678');
    expect(toHex(backupSeedFromPhraseSubRoot(B.phrase.mnemonic, B.phrase.passphrase))).toBe('0x' + V.erc8543E.E);
  });

  it('the default is the root E with a passphrase too, backupSeedFromPhraseLegacy is the same function, and the sub-root E stays opt-in', () => {
    // Independently computed with scripts/erc8499-vectors.py (Python standard library): phrase abandon x23 art, passphrase TREZOR.
    const phrase = B.phrase.mnemonic;

    expect(toHex(backupSeedFromPhrase(phrase, 'TREZOR'))).toBe('0x730c74ee7f4002dd7bf60827d09139f3ced4dd4d1c8d7210eec9d28f92b7d77c');
    expect(toHex(backupSeedFromPhraseSubRoot(phrase, 'TREZOR'))).toBe('0xf86c60fe794eb35324a87c5547ef1f05c296d59ad73eaf4065d0c1454f5748ca');
    expect(toHex(backupSeedFromPhraseLegacy(phrase, 'TREZOR'))).toBe('0x730c74ee7f4002dd7bf60827d09139f3ced4dd4d1c8d7210eec9d28f92b7d77c');

    for (const passphrase of ['', 'TREZOR']) {
      expect(toHex(backupSeedFromPhraseLegacy(phrase, passphrase))).toBe(toHex(backupSeedFromPhrase(phrase, passphrase)));
      expect(toHex(backupSeedFromPhraseSubRoot(phrase, passphrase))).not.toBe(toHex(backupSeedFromPhrase(phrase, passphrase)));
    }
  });

  it('the root itself under example.app.gas gives the pre-sub-root ERC-8499 value (legacy, kept to show the break)', () => {
    expect(toHex(erc8499AppSecret(erc8499Root(B.phrase.mnemonic), 'example.app.gas'))).toBe(B.phrase.exampleAppGas);
  });

  it('a passphrase changes E; the phrase restores the whole backup', () => {
    const a = backupSeedFromPhrase(B.phrase.mnemonic);
    const b = backupSeedFromPhrase(B.phrase.mnemonic, 'TREZOR');

    expect(toHex(a)).not.toBe(toHex(b));

    const account = B.seed.account;
    const first = deriveBackup(a, account);
    const again = deriveBackup(backupSeedFromPhrase(` ${B.phrase.mnemonic.toUpperCase()} `), account);

    expect(again.recovery.commitment).toBe(first.recovery.commitment);
    expect(toHex(again.recovery.secret)).toBe(toHex(first.recovery.secret));
    expect(toHex(again.stealth.masterKey)).toBe(toHex(first.stealth.masterKey));
  });

  it('rejects a bad phrase', () => {
    expect(() => backupSeedFromPhrase(Array(24).fill('abandon').join(' '))).toThrow(StealthError);
  });
});
