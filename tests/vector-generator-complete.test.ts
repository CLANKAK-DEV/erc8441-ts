/**
 * Negative tests for the fail-loud vector generators (conformance/complete.ts).
 * Each case removes an expected scheme or vector, or truncates an output, and checks that the
 * generator refuses it with a clear error, exits non-zero, and leaves the committed files untouched.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  checkConformanceComplete,
  checkKnownAnswersComplete,
  checkSpecTraceComplete,
  IncompleteVectorsError,
} from '../conformance/complete.ts';
import { buildAll } from '../conformance/spec-trace/build.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const committed = [
  'conformance/spec-trace/scheme1.json',
  'conformance/spec-trace/scheme3.json',
  'conformance/spec-trace/mlkem1024-draft.json',
  'conformance/generated.json',
  'tests/vectors/scheme3-known-answers.json',
];
const hash = (p: string): string => createHash('sha256').update(readFileSync(join(root, p))).digest('hex');

function problemsOf(fn: () => void): string[] {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(IncompleteVectorsError);
    return (e as IncompleteVectorsError).problems;
  }
  throw new Error('expected IncompleteVectorsError');
}

describe('vector generators fail loudly on incomplete output', () => {
  const built = buildAll();

  it('accepts the complete spec-trace output', () => {
    expect(() => checkSpecTraceComplete(built)).not.toThrow();
  });

  it('rejects a missing scheme file', () => {
    const { 'scheme3.json': _drop, ...rest } = built;
    expect(problemsOf(() => checkSpecTraceComplete(rest))).toContain('scheme3.json: expected scheme file is missing');
  });

  it('rejects a missing vector inside a scheme', () => {
    const doc = JSON.parse(built['scheme3.json']!);
    doc.vectors = doc.vectors.filter((v: { id: string }) => v.id !== 's3/neg/ct-tampered');
    const files = { ...built, 'scheme3.json': JSON.stringify(doc, null, 1) + '\n' };
    const p = problemsOf(() => checkSpecTraceComplete(files));
    expect(p).toContain('scheme3.json: expected vector s3/neg/ct-tampered is missing');
    expect(p.some((x) => x.startsWith('scheme3.json: counts.'))).toBe(true);
  });

  it('rejects a vector whose steps were lost', () => {
    const doc = JSON.parse(built['scheme1.json']!);
    doc.vectors[0].steps = [];
    const files = { ...built, 'scheme1.json': JSON.stringify(doc, null, 1) + '\n' };
    expect(problemsOf(() => checkSpecTraceComplete(files)).some((x) => x.includes('has no steps'))).toBe(true);
  });

  it('rejects truncated JSON', () => {
    const files = { ...built, 'mlkem1024-draft.json': built['mlkem1024-draft.json']!.slice(0, 5000) };
    expect(problemsOf(() => checkSpecTraceComplete(files)).some((x) => x.startsWith('mlkem1024-draft.json: output is not valid JSON'))).toBe(true);
  });

  it('rejects known-answer output with a missing vector', () => {
    const raw = readFileSync(join(root, 'tests/vectors/scheme3-known-answers.json'), 'utf8');
    expect(() => checkKnownAnswersComplete(raw)).not.toThrow();
    const doc = JSON.parse(raw);
    doc.vectors = doc.vectors.filter((v: { id: string }) => v.id !== 'KA-E0');
    expect(problemsOf(() => checkKnownAnswersComplete(JSON.stringify(doc, null, 1) + '\n'))).toContain(
      'scheme3-known-answers.json: expected vector KA-E0 is missing',
    );
    expect(problemsOf(() => checkKnownAnswersComplete(raw.slice(0, 200))).length).toBeGreaterThan(0);
  });

  it('rejects conformance output with a missing payment', () => {
    const raw = readFileSync(join(root, 'conformance/generated.json'), 'utf8');
    expect(() => checkConformanceComplete(raw)).not.toThrow();
    const doc = JSON.parse(raw);
    doc.paymentsA.pop();
    delete doc.paymentB;
    const p = problemsOf(() => checkConformanceComplete(JSON.stringify(doc, null, 1) + '\n'));
    expect(p).toContain('conformance/generated.json: expected 8 payments for A, got 7');
    expect(p).toContain('conformance/generated.json: paymentB is missing');
  });

  it('CLI: a generator that throws exits 1 with a clear message and writes nothing', () => {
    const before = committed.map(hash);
    // Run the real spec-trace generator in a copy where build.ts is replaced by one that drops a scheme.
    const dir = mkdtempSync(join(tmpdir(), 'vecgen-'));
    try {
      for (const d of ['conformance', 'src', 'tests']) cpSync(join(root, d), join(dir, d), { recursive: true });
      cpSync(join(root, 'package.json'), join(dir, 'package.json'));
      symlinkSync(join(root, 'node_modules'), join(dir, 'node_modules'));
      writeFileSync(
        join(dir, 'conformance/spec-trace/build.ts'),
        "export function buildAll(): Record<string, string> {\n" +
          "  return {};\n" +
          "}\n",
      );
      const res = spawnSync(process.execPath, ['conformance/spec-trace/generate.ts'], { cwd: dir, encoding: 'utf8' });
      expect(res.status).toBe(1);
      expect(res.stderr).toContain('incomplete vector output, nothing written');
      expect(res.stderr).toContain('scheme3.json: expected scheme file is missing');
      for (const p of committed.slice(0, 3)) {
        expect(readFileSync(join(dir, p), 'utf8')).toBe(readFileSync(join(root, p), 'utf8'));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    expect(committed.map(hash)).toEqual(before);
  });
});
