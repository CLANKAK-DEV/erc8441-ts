/**
 * Fail-loud checks for the test-vector generators (inspired by ProjectZKM/Ziren PR 630, where an
 * incomplete vk_map.bin was written without an error).
 *
 * A generator builds every output in memory, calls checkComplete, and only then writes. If an
 * expected scheme file or vector is missing, or an output is not complete JSON, it throws
 * IncompleteVectorsError, the CLI prints the problems and exits 1, and no file is touched.
 * Outputs are written to a temp file and renamed, so a failed write never leaves a half file.
 */
import { renameSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export class IncompleteVectorsError extends Error {
  readonly problems: string[];

  constructor(problems: string[]) {
    super('incomplete vector output, nothing written:\n- ' + problems.join('\n- '));
    this.name = 'IncompleteVectorsError';
    this.problems = problems;
  }
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Parse serialized output; report a problem instead of throwing a bare SyntaxError. */
function parse(name: string, text: unknown, problems: string[]): unknown {
  if (typeof text !== 'string' || text.length === 0) {
    problems.push(name + ': output is empty');
    return undefined;
  }
  if (!text.endsWith('\n')) problems.push(name + ': output does not end with a newline (truncated?)');
  try {
    return JSON.parse(text);
  } catch (e) {
    problems.push(name + ': output is not valid JSON (' + (e as Error).message + ')');
    return undefined;
  }
}

export type SpecTraceExpected = Record<string, readonly string[]>;

/** Expected spec-trace files and the vector ids each one must contain. Extra vectors are allowed. */
export const SPEC_TRACE_EXPECTED: SpecTraceExpected = {
  'scheme1.json': [
    's1/pos/R1-0', 's1/pos/R1-1', 's1/pos/R2-0', 's1/pos/R2-1', 's1/pos/R3-0', 's1/pos/R3-1',
    's1/neg/view-tag-mismatch', 's1/neg/wrong-viewing-key', 's1/neg/epk-hybrid-prefix', 's1/neg/epk-not-on-curve',
    's1/neg/meta-address-65-bytes', 's1/mis/shared-point-uncompressed', 's1/mis/shared-point-x-only', 's1/mis/shared-hash-sha256',
  ],
  'scheme3.json': [
    's3/pos/A-0', 's3/pos/A-1', 's3/pos/A-2', 's3/pos/A-3', 's3/pos/B-0', 's3/pos/B-1', 's3/pos/C-0', 's3/pos/C-1',
    's3/pos/D-0', 's3/pos/D-1',
    's3/neg/view-tag-mismatch', 's3/neg/ct-tampered', 's3/neg/epk-substituted', 's3/neg/epk-hybrid-prefix',
    's3/neg/epk-not-on-curve', 's3/neg/ephemeral-key-truncated', 's3/neg/address-substituted', 's3/neg/wrong-recipient',
    's3/neg/ek-coefficient-out-of-range', 's3/neg/meta-address-truncated', 's3/neg/meta-viewing-key-invalid',
    's3/neg/esk-zero', 's3/neg/esk-equals-n', 's3/neg/keygen-seed-127-bytes', 's3/neg/keygen-spending-equals-viewing',
    's3/neg/keygen-spending-equals-z', 's3/neg/keygen-spending-zero', 's3/neg/keygen-viewing-equals-n',
    's3/neg/offset-base-zero', 's3/neg/offset-base-n', 's3/neg/offset-base-max',
    's3/mis/offset-reduced-mod-n', 's3/mis/combiner-sha256', 's3/mis/combiner-no-domain', 's3/mis/combiner-secrets-swapped',
    's3/mis/combiner-without-ek', 's3/mis/combiner-ss-pq-only', 's3/mis/suite-domain-confusion', 's3/mis/offset-little-endian',
    's3/mis/view-tag-offset-domain', 's3/mis/address-from-compressed-key',
  ],
  'mlkem1024-draft.json': [
    'mlkem1024/pos/A-0', 'mlkem1024/pos/B-0', 'mlkem1024/pos/C-0', 'mlkem1024/pos/D-0',
    'mlkem1024/neg/view-tag-mismatch', 'mlkem1024/neg/ct-tampered', 'mlkem1024/neg/ephemeral-key-truncated',
    'mlkem1024/neg/wrong-recipient', 'mlkem1024/neg/ek-coefficient-out-of-range', 'mlkem1024/neg/meta-address-truncated',
    'mlkem1024/neg/scheme3-announcement', 'mlkem1024/neg/scheme3-meta-address', 'mlkem1024/mis/suite-domain-confusion',
  ],
};

export function checkSpecTraceComplete(files: Record<string, string>, expected: SpecTraceExpected = SPEC_TRACE_EXPECTED): void {
  const problems: string[] = [];

  for (const [name, ids] of Object.entries(expected)) {
    if (!(name in files)) {
      problems.push(name + ': expected scheme file is missing');
      continue;
    }
    const doc = parse(name, files[name], problems);
    if (doc === undefined) continue;
    if (!isObj(doc) || !Array.isArray(doc.vectors)) {
      problems.push(name + ': no "vectors" array');
      continue;
    }
    const seen = new Set<string>();
    doc.vectors.forEach((v: unknown, i: number) => {
      if (!isObj(v) || typeof v.id !== 'string') {
        problems.push(name + ': vector ' + i + ' has no id');
        return;
      }
      seen.add(v.id);
      if (!Array.isArray(v.steps) || v.steps.length === 0) problems.push(name + ': vector ' + v.id + ' has no steps');
      if (!isObj(v.expect)) problems.push(name + ': vector ' + v.id + ' has no expect');
      if (v.kind === 'positive' && !isObj(v.outputs)) problems.push(name + ': positive vector ' + v.id + ' has no outputs');
    });
    for (const id of ids) if (!seen.has(id)) problems.push(name + ': expected vector ' + id + ' is missing');
    if (isObj(doc.counts)) {
      const kinds: Record<string, number> = {};
      for (const v of doc.vectors) if (isObj(v) && typeof v.kind === 'string') kinds[v.kind] = (kinds[v.kind] ?? 0) + 1;
      for (const [kind, n] of Object.entries(doc.counts)) {
        if ((kinds[kind] ?? 0) !== n) problems.push(name + ': counts.' + kind + ' is ' + String(n) + ' but ' + (kinds[kind] ?? 0) + ' vectors have that kind');
      }
    }
  }
  if (problems.length) throw new IncompleteVectorsError(problems);
}

export const KNOWN_ANSWERS_EXPECTED: readonly string[] = [
  'KA-A0', 'KA-A1', 'KA-A2', 'KA-A3', 'KA-A4', 'KA-A5', 'KA-A6', 'KA-A7', 'KA-B0', 'KA-C0', 'KA-D0', 'KA-E0',
];
const KA_FIELDS = ['seed', 'metaAddress', 'trackingKey', 'spendingKey', 'esk', 'm', 'stealthAddress', 'ephemeralPubKey', 'viewTag', 'stealthKey'];

export function checkKnownAnswersComplete(text: string, expected: readonly string[] = KNOWN_ANSWERS_EXPECTED): void {
  const name = 'scheme3-known-answers.json';
  const problems: string[] = [];
  const doc = parse(name, text, problems);

  if (doc !== undefined) {
    if (!isObj(doc) || !Array.isArray(doc.vectors)) problems.push(name + ': no "vectors" array');
    else {
      const seen = new Set<string>();
      for (const v of doc.vectors as unknown[]) {
        if (!isObj(v) || typeof v.id !== 'string') {
          problems.push(name + ': a vector has no id');
          continue;
        }
        seen.add(v.id);
        for (const f of KA_FIELDS) if (v[f] === undefined || v[f] === null || v[f] === '') problems.push(name + ': vector ' + v.id + ' has no ' + f);
      }
      for (const id of expected) if (!seen.has(id)) problems.push(name + ': expected vector ' + id + ' is missing');
    }
  }
  if (problems.length) throw new IncompleteVectorsError(problems);
}

const GEN_RECIPIENT_FIELDS = ['seed', 'metaAddress', 'trackingKey', 'spendingKey'];
const GEN_PAYMENT_FIELDS = ['esk', 'm', 'stealthAddress', 'ephemeralPubKey', 'viewTag'];

export function checkConformanceComplete(text: string, paymentsA = 8): void {
  const name = 'conformance/generated.json';
  const problems: string[] = [];
  const doc = parse(name, text, problems);

  if (doc !== undefined) {
    if (!isObj(doc)) problems.push(name + ': not an object');
    else {
      const rec = isObj(doc.recipients) ? doc.recipients : {};
      for (const r of ['A', 'B']) {
        const x = rec[r];
        if (!isObj(x)) problems.push(name + ': recipient ' + r + ' is missing');
        else for (const f of GEN_RECIPIENT_FIELDS) if (x[f] === undefined) problems.push(name + ': recipient ' + r + ' has no ' + f);
      }
      const pa = Array.isArray(doc.paymentsA) ? doc.paymentsA : [];
      if (pa.length !== paymentsA) problems.push(name + ': expected ' + paymentsA + ' payments for A, got ' + pa.length);
      pa.forEach((p: unknown, i: number) => {
        if (!isObj(p)) problems.push(name + ': paymentsA[' + i + '] is not an object');
        else for (const f of [...GEN_PAYMENT_FIELDS, 'stealthKey']) if (p[f] === undefined) problems.push(name + ': paymentsA[' + i + '] has no ' + f);
      });
      const pb = doc.paymentB;
      if (!isObj(pb)) problems.push(name + ': paymentB is missing');
      else for (const f of GEN_PAYMENT_FIELDS) if (pb[f] === undefined) problems.push(name + ': paymentB has no ' + f);
    }
  }
  if (problems.length) throw new IncompleteVectorsError(problems);
}

/** Write via temp file + rename, so the target is either the old file or the complete new one. */
export function writeAtomic(path: URL | string, text: string): void {
  const target = typeof path === 'string' ? path : fileURLToPath(path);
  const tmp = target + '.tmp-' + process.pid;
  try {
    writeFileSync(tmp, text);
    renameSync(tmp, target);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

/** CLI helper: run the generator, report IncompleteVectorsError clearly, exit 1. */
export function runGenerator(main: () => void): void {
  try {
    main();
  } catch (e) {
    if (e instanceof IncompleteVectorsError) console.error('vector generator: ' + e.message);
    else console.error('vector generator failed, nothing written: ' + ((e as Error).stack ?? String(e)));
    process.exitCode = 1;
  }
}
