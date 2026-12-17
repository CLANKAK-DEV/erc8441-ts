import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { build, recoveryBreak } from '../scripts/pq-derivation-vectors.ts';

const committed = JSON.parse(readFileSync(new URL('../assets/pq-derivation-cross-check/vectors.json', import.meta.url), 'utf8')) as ReturnType<typeof build>;

describe('PQ derivation cross-check vectors (path A SLIP-0010 hardened, path B SLIP-0027), provisional', () => {
  it('recomputes the committed vectors exactly (python generate.py --check covers the second implementation)', () => {
    expect(build()).toEqual(committed);
  });

  it('matches the official BIP-39 seeds of the TREZOR vectors', () => {
    const seeds = Object.fromEntries(committed.cases.map((c) => [c.id, c.bip39Seed]));
    expect(seeds['legal-winner']).toBe('2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607');
    expect(seeds['hamster']).toBe('64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440');
    expect(seeds['abandon-about']).toBe('5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4');
  });

  it('path B equals the committed provisional SLIP-0027 vectors of src/slip0027-stealth.ts', () => {
    const old = JSON.parse(readFileSync(new URL('../assets/slip0027-stealth/vectors.json', import.meta.url), 'utf8')) as { cases: { metaAddressKeccak256: string }[] };
    expect(committed.cases[0]!.pathB.metaAddressKeccak256).toBe(old.cases[0]!.metaAddressKeccak256);
  });

  it('gives every path a different meta-address for one phrase, and a payment is found only under the convention it was sent to', () => {
    const r = recoveryBreak();
    expect(r.allDistinct).toBe(true);
    expect(r.payment.foundByPathA).toBe(true);
    expect(r.payment.foundByPathA_coinType60).toBe(false);
    expect(r.payment.foundByPathB).toBe(false);
  });
});
