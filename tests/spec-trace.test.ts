/**
 * Spec-trace vectors (conformance/spec-trace): deterministic, schema-valid, replayable step by step,
 * and cross-checked against two implementations that share no code with src/.
 */
import { readFileSync } from 'node:fs';

import { deriveStealthAddress as s1Derive, spendPrivateKeyFrom } from '@ephmoney/stealth-receive';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';

import { buildAll } from '../conformance/spec-trace/build.ts';
import { decodeValue, encodeValue, evaluate, OPS, type Op, type Params, type Value } from '../conformance/spec-trace/ops.ts';
import generated from '../conformance/generated.json' with { type: 'json' };
import schema from '../conformance/spec-trace/schema.json' with { type: 'json' };
import { oracleSend } from './oracle/spec-oracle.ts';
import section2 from './vectors/section-2.json' with { type: 'json' };

type JsonValue = string | number | boolean | null;
type Step = { id: string; op: Op; args: string[]; params?: Params; value: JsonValue };
type Vector = {
  id: string;
  kind: 'positive' | 'negative' | 'mismatch';
  base?: string;
  steps: Step[];
  outputs?: Record<string, string | number>;
  expect: { outcome: string; step?: string; correct?: string; buggy?: string; library_error?: string };
};
type TraceFile = { scheme: number | null; status: string; counts: Record<string, number>; vectors: Vector[] };

const NAMES = ['scheme1.json', 'scheme3.json', 'mlkem1024-draft.json'] as const;
const dir = new URL('../conformance/spec-trace/', import.meta.url);
const text = Object.fromEntries(NAMES.map((n) => [n, readFileSync(new URL(n, dir), 'utf8')])) as Record<(typeof NAMES)[number], string>;
const files = Object.fromEntries(NAMES.map((n) => [n, JSON.parse(text[n]) as TraceFile])) as Record<(typeof NAMES)[number], TraceFile>;

const same = (a: JsonValue, b: JsonValue): boolean => (typeof a === 'string' && typeof b === 'string' ? a.toLowerCase() === b.toLowerCase() : a === b);
const lc = (s: string): string => s.toLowerCase().replace(/^0x/, '');

/** Replay one vector with the reference ops. Returns the environment and every step that disagrees. */
function replay(file: TraceFile, vector: Vector, cache = new Map<string, Map<string, Value>>()): { env: Map<string, Value>; errors: string[] } {
  const errors: string[] = [];
  let env = new Map<string, Value>();

  if (vector.base !== undefined) {
    const base = file.vectors.find((v) => v.id === vector.base);

    if (base === undefined || base.base !== undefined) {
      return { env, errors: [vector.id + ': base ' + vector.base + ' missing or itself derived'] };
    }

    env = new Map(cache.get(base.id) ?? replay(file, base, cache).env);
  }

  for (const step of vector.steps) {
    if (env.has(step.id)) {
      errors.push(step.id + ': duplicate id');
      continue;
    }

    const missing = step.args.filter((a) => !env.has(a));

    if (missing.length > 0) {
      errors.push(step.id + ': unknown args ' + missing.join(','));
      continue;
    }

    const value = step.op === 'input' ? decodeValue(step.value) : evaluate(step.op, step.args.map((a) => env.get(a)!), step.params);

    if (!same(encodeValue(value), step.value)) {
      errors.push(step.id + ': recorded ' + String(step.value).slice(0, 18) + ', replayed ' + String(encodeValue(value)).slice(0, 18));
    }

    env.set(step.id, value);
  }

  if (vector.base === undefined) {
    cache.set(vector.id, env);
  }

  return { env, errors };
}

describe('spec-trace vectors', () => {
  it('regenerating gives byte-identical files (and re-runs every library cross-check in build.ts)', () => {
    const built = buildAll();

    for (const name of NAMES) {
      expect(built[name] === text[name], name + ' is stale: run npm run spec-trace').toBe(true);
    }
  });

  it('every file validates against schema.json, and the schema op list is ops.ts', () => {
    const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false, allowUnionTypes: true });
    const validate = ajv.compile(schema);

    for (const name of NAMES) {
      expect(validate(files[name]) ? [] : validate.errors, name).toEqual([]);
    }

    expect(schema.$defs.step.properties.op.enum).toEqual([...OPS]);

    const broken = structuredClone(files['scheme1.json']) as unknown as { vectors: { steps: { op: string }[]; outputs?: unknown }[] };

    broken.vectors[0]!.steps[1]!.op = 'sha512';
    delete broken.vectors[1]!.outputs;
    expect(validate(broken)).toBe(false);
  });

  it('counts, ids and draft labelling', () => {
    for (const name of NAMES) {
      const f = files[name];
      const ids = f.vectors.map((v) => v.id);

      expect(new Set(ids).size, name).toBe(ids.length);

      for (const kind of ['positive', 'negative', 'mismatch'] as const) {
        expect(f.counts[kind], name + ' ' + kind).toBe(f.vectors.filter((v) => v.kind === kind).length);
      }
    }

    expect(files['scheme3.json'].counts).toEqual({ positive: 10, negative: 21, mismatch: 10 });
    expect(files['scheme1.json'].counts).toEqual({ positive: 6, negative: 5, mismatch: 3 });
    expect(files['mlkem1024-draft.json'].counts).toEqual({ positive: 4, negative: 8, mismatch: 1 });
    expect(files['mlkem1024-draft.json']).toMatchObject({ status: 'draft', scheme: null });
    expect(files['scheme3.json']).toMatchObject({ status: 'normative', scheme: 3 });
  });

  for (const name of NAMES) {
    it(name + ': every step replays, and every vector ends the way its expect says', () => {
      const file = files[name];
      const cache = new Map<string, Map<string, Value>>();

      for (const vector of file.vectors) {
        const { env, errors } = replay(file, vector, cache);

        expect(errors, vector.id).toEqual([]);

        const own = vector.steps.map((s) => s.id);
        const { expect: e } = vector;

        if (e.outcome === 'match') {
          for (const id of own.filter((i) => i.endsWith('_ok'))) expect(env.get(id), vector.id + ' ' + id).toBe(true);
          expect(own.some((i) => i.endsWith('stealth_sk_ok')), vector.id).toBe(true);
        } else if (e.outcome === 'reject' || e.outcome === 'no-match') {
          expect(own.at(-1), vector.id + ' fails at its last step').toBe(e.step);
          expect([false, null], vector.id).toContain(env.get(e.step!));
        } else {
          expect(encodeValue(env.get(e.correct!)!), vector.id).not.toEqual(encodeValue(env.get(e.buggy!)!));
        }
      }
    });
  }

  it('a single changed intermediate value is caught by the replay', () => {
    const file = structuredClone(files['scheme3.json']);
    const vector = file.vectors[0]!;
    const step = vector.steps.find((s) => s.id === 'r.ss')!;
    const v = String(step.value);

    step.value = v.slice(0, -1) + (v.endsWith('0') ? '1' : '0');

    expect(replay(file, vector).errors.some((x) => x.startsWith('r.ss:'))).toBe(true);
  });

  it('scheme 3 positives agree with the independent spec oracle (tests/oracle) and the official V3-09 keygen', () => {
    for (const v of files['scheme3.json'].vectors.filter((x) => x.kind === 'positive')) {
      const get = (id: string): string => String(v.steps.find((s) => s.id === id)!.value);
      const o = oracleSend(decodeValue(get('meta_address')) as Uint8Array, decodeValue(get('esk')) as Uint8Array, decodeValue(get('m')) as Uint8Array)!;

      expect(o.address, v.id).toBe(String(v.outputs!.stealth_address).toLowerCase());
      expect(encodeValue(o.epkCt), v.id).toBe(v.outputs!.ephemeral_pub_key);
      expect(o.viewTag, v.id).toBe(v.outputs!.view_tag);
    }

    const a0 = files['scheme3.json'].vectors[0]!;

    expect(lc(String(a0.outputs!.meta_address))).toBe(lc(section2.vectors['V3-09'].expect.meta_address));
  });

  it('scheme 3 A-0 to A-3 and B-0 are the payments of conformance/generated.json', () => {
    const byId = new Map(files['scheme3.json'].vectors.map((v) => [v.id, v]));
    const pairs = [...generated.paymentsA.slice(0, 4).map((p, i) => ['s3/pos/A-' + i, p] as const), ['s3/pos/B-0', generated.paymentB] as const];

    for (const [id, p] of pairs) {
      const out = byId.get(id)!.outputs!;

      expect(out.stealth_address, id).toBe(p.stealthAddress);
      expect(out.ephemeral_pub_key, id).toBe(p.ephemeralPubKey);
      expect(out.view_tag, id).toBe(p.viewTag);
    }
  });

  it('scheme 1 positives agree with @ephmoney/stealth-receive', () => {
    for (const v of files['scheme1.json'].vectors.filter((x) => x.kind === 'positive')) {
      const esk = String(v.steps.find((s) => s.id === 'esk')!.value);
      const d = s1Derive(String(v.outputs!.meta_address), decodeValue(esk) as Uint8Array);

      expect(d.stealthAddress, v.id).toBe(v.outputs!.stealth_address);
      expect(d.ephemeralPublicKey, v.id).toBe(v.outputs!.ephemeral_pub_key);
      expect(Number.parseInt(d.viewTag, 16), v.id).toBe(v.outputs!.view_tag);
      expect(spendPrivateKeyFrom(String(v.outputs!.spending_sk), d.sharedHash), v.id).toBe(v.outputs!.stealth_sk);
    }
  });

  it('the draft ML-KEM-1024 suite uses the same seeds and different keys and addresses than schemeId 3', () => {
    const s3 = files['scheme3.json'].vectors[0]!;
    const d = files['mlkem1024-draft.json'].vectors[0]!;
    const seed = (v: Vector): JsonValue => v.steps.find((s) => s.id === 'keygen_seed')!.value;

    expect(seed(d)).toBe(seed(s3));
    expect(String(d.outputs!.meta_address).length).toBe(2 + 2 * 1634);
    expect(String(d.outputs!.ephemeral_pub_key).length).toBe(2 + 2 * 1601);
    expect(d.outputs!.stealth_address).not.toBe(s3.outputs!.stealth_address);
  });
});
