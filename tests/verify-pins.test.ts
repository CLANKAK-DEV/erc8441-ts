import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('..', import.meta.url));

describe('verify-pins', () => {
  it('passes all offline pin and OVERVIEW.md coverage checks', () => {
    const out = execFileSync(process.execPath, ['scripts/verify-pins.mjs'], {
      cwd: root,
      encoding: 'utf8',
    });
    expect(out).toMatch(/verify-pins: OK/);
  });
});
