import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/** vectors/scheme3-v1.json stays what scripts/gen-vectors.mjs writes (A-102). */
describe('vectors/scheme3-v1.json', () => {
  it('scripts/gen-vectors.mjs --check passes: byte-identical, sha256 line, equal to conformance/generated.json', () => {
    const out = execFileSync(process.execPath, ['scripts/gen-vectors.mjs', '--check'], { cwd: new URL('..', import.meta.url), encoding: 'utf8' });

    expect(out).toMatch(/^vectors\/scheme3-v1\.json ok: /);
  });

  it('has 8 payments to A with a stealth key and 1 payment to B, in the conformance format', () => {
    const file = JSON.parse(readFileSync(new URL('../vectors/scheme3-v1.json', import.meta.url), 'utf8')) as {
      version: number;
      sha256: string;
      paymentsA: { stealthKey: string }[];
      paymentB: Record<string, unknown>;
    };

    expect(file.version).toBe(1);
    expect(file.sha256).toMatch(/= [0-9a-f]{64}$/);
    expect(file.paymentsA).toHaveLength(8);
    expect(file.paymentsA.every((p) => /^0x[0-9a-f]{64}$/.test(p.stealthKey))).toBe(true);
    expect(file.paymentB).not.toHaveProperty('stealthKey');
  });
});
