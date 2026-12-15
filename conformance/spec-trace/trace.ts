/**
 * Builders for spec-trace vectors. Each builder records every intermediate value of one procedure
 * as an ordered list of steps; ops.ts defines what each step computes.
 */
import { checksumAddress } from '../../src/curve.ts';
import { encodeValue, evaluate, hex, type Op, type Params, type Value } from './ops.ts';

export type Step = {
  id: string;
  op: Op;
  args: string[];
  params?: Params;
  spec?: string;
  value: string | number | boolean | null;
};

export type Expect =
  | { outcome: 'match' }
  | { outcome: 'reject'; step: string; library_error?: string }
  | { outcome: 'no-match'; step: string }
  | { outcome: 'differs'; correct: string; buggy: string };

export type Vector = {
  id: string;
  kind: 'positive' | 'negative' | 'mismatch';
  case?: string;
  description: string;
  base?: string;
  steps: Step[];
  outputs?: Record<string, string | number>;
  expect: Expect;
};

/** Ordered step recorder. Values are computed immediately, so a builder can stop on a failure. */
export class Trace {
  readonly steps: Step[] = [];
  readonly env: Map<string, Value>;

  constructor(base?: Trace) {
    this.env = new Map(base?.env ?? []);
  }

  input(id: string, value: Uint8Array, spec?: string): Uint8Array {
    this.push({ id, op: 'input', args: [], ...(spec ? { spec } : {}), value: hex(value) }, value);

    return value;
  }

  step(id: string, op: Op, args: string[], params?: Params, spec?: string): Value {
    const value = evaluate(op, args.map((a) => this.get(a)), params);

    this.push({ id, op, args, ...(params ? { params } : {}), ...(spec ? { spec } : {}), value: encodeValue(value) }, value);

    return value;
  }

  get(id: string): Value {
    if (!this.env.has(id)) {
      throw new Error('unknown step ' + id);
    }

    return this.env.get(id)!;
  }

  bytes(id: string): Uint8Array {
    const v = this.get(id);

    if (!(v instanceof Uint8Array)) {
      throw new Error(id + ' is not bytes');
    }

    return v;
  }

  private push(step: Step, value: Value): void {
    if (this.env.has(step.id)) {
      throw new Error('duplicate step id ' + step.id);
    }

    this.steps.push(step);
    this.env.set(step.id, value);
  }
}

export type HybridParams = {
  parameterSet: 'ML-KEM-768' | 'ML-KEM-1024';
  combinerDomain: string;
  metaAddressLength: number;
  ephemeralPubKeyLength: number;
};

const S = {
  keygen: 'ERC-8441 2.1',
  meta: 'ERC-8441 2.2',
  send: 'ERC-8441 2.4',
  combiner: 'ERC-8441 1.1',
  offset: 'ERC-8441 1',
  viewTag: 'ERC-8441 1',
  scan: 'ERC-8441 2.5',
  stealthKey: 'ERC-8441 2 (stealth_sk)',
  fips203: 'FIPS 203',
  address: 'Ethereum address of a secp256k1 key',
  e5564: 'ERC-5564 scheme 1',
};

/** The domain separators, as steps, so the trace is self-contained. */
export function domains(t: Trace, p: HybridParams): void {
  t.step('ds_combiner', 'utf8', [], { text: p.combinerDomain }, S.combiner);
  t.step('ds_offset', 'utf8', [], { text: 'pq-stealth/offset/v1' }, S.offset);
  t.step('ds_view_tag', 'utf8', [], { text: 'pq-stealth/view-tag/v1' }, S.viewTag);
}

/** Section 2.1 keygen from the 128-byte seed. Returns false when the seed is rejected. */
export function hybridKeygen(t: Trace, p: HybridParams): { ok: boolean; failed?: string } {
  const kem = { parameter_set: p.parameterSet };

  t.step('seed_length_ok', 'bytes.length_check', ['keygen_seed'], { length: 128 }, S.keygen);
  if (t.get('seed_length_ok') !== true) return { ok: false, failed: 'seed_length_ok' };
  t.step('spending_sk', 'slice', ['keygen_seed'], { start: 0, end: 32 }, S.keygen);
  t.step('viewing_sk_ec', 'slice', ['keygen_seed'], { start: 32, end: 64 }, S.keygen);
  t.step('kem_d', 'slice', ['keygen_seed'], { start: 64, end: 96 }, S.keygen);
  t.step('kem_z', 'slice', ['keygen_seed'], { start: 96, end: 128 }, S.keygen);
  t.step('spending_sk_ok', 'scalar.check', ['spending_sk'], undefined, S.keygen);
  if (t.get('spending_sk_ok') !== true) return { ok: false, failed: 'spending_sk_ok' };
  t.step('viewing_sk_ec_ok', 'scalar.check', ['viewing_sk_ec'], undefined, S.keygen);
  if (t.get('viewing_sk_ec_ok') !== true) return { ok: false, failed: 'viewing_sk_ec_ok' };

  for (const other of ['viewing_sk_ec', 'kem_d', 'kem_z']) {
    const id = 'spending_sk_ne_' + other;

    t.step(id, 'neq', ['spending_sk', other], undefined, S.keygen + ' (spending_seed must differ)');
    if (t.get(id) !== true) return { ok: false, failed: id };
  }

  t.step('spending_pk', 'secp256k1.mul_g', ['spending_sk'], undefined, S.keygen);
  t.step('viewing_pk_ec', 'secp256k1.mul_g', ['viewing_sk_ec'], undefined, S.keygen);
  t.step('ek', 'mlkem.keygen_internal.ek', ['kem_d', 'kem_z'], kem, S.fips203 + ' KeyGen_internal');
  t.step('dk', 'mlkem.keygen_internal.dk', ['kem_d', 'kem_z'], kem, S.fips203 + ' KeyGen_internal');
  t.step('meta_address', 'concat', ['spending_pk', 'viewing_pk_ec', 'ek'], undefined, S.meta);
  t.step('tracking_key', 'concat', ['viewing_sk_ec', 'kem_d', 'kem_z'], undefined, S.keygen);

  return { ok: true };
}

/**
 * Section 2.4 send to the meta-address held in step `meta`, with fixed `esk` and `m`.
 * Step ids get the prefix `pre`. Returns the failing check id, or null.
 */
export function hybridSend(t: Trace, p: HybridParams, meta: string, pre = 's.', esk = 'esk'): string | null {
  const kem = { parameter_set: p.parameterSet };
  const id = (x: string): string => pre + x;
  const check = (x: string): boolean => t.get(id(x)) === true;

  t.step(id('meta_length_ok'), 'bytes.length_check', [meta], { length: p.metaAddressLength }, S.meta);
  if (!check('meta_length_ok')) return id('meta_length_ok');
  t.step(id('spending_pk'), 'slice', [meta], { start: 0, end: 33 }, S.meta);
  t.step(id('viewing_pk_ec'), 'slice', [meta], { start: 33, end: 66 }, S.meta);
  t.step(id('ek'), 'slice', [meta], { start: 66 }, S.meta);
  t.step(id('spending_pk_ok'), 'secp256k1.point_check', [id('spending_pk')], undefined, S.meta);
  if (!check('spending_pk_ok')) return id('spending_pk_ok');
  t.step(id('viewing_pk_ec_ok'), 'secp256k1.point_check', [id('viewing_pk_ec')], undefined, S.meta);
  if (!check('viewing_pk_ec_ok')) return id('viewing_pk_ec_ok');
  t.step(id('ek_ok'), 'mlkem.ek_check', [id('ek')], kem, S.fips203 + ' 7.2');
  if (!check('ek_ok')) return id('ek_ok');
  t.step(id('esk_ok'), 'scalar.check', [esk], undefined, S.send);
  if (!check('esk_ok')) return id('esk_ok');
  t.step(id('epk'), 'secp256k1.mul_g', [esk], undefined, S.send);
  t.step(id('ct'), 'mlkem.encaps_internal.ct', [id('ek'), 'm'], kem, S.fips203 + ' Encaps_internal');
  t.step(id('ss_pq'), 'mlkem.encaps_internal.ss', [id('ek'), 'm'], kem, S.fips203 + ' Encaps_internal');
  t.step(id('ss_ec'), 'secp256k1.ecdh_x', [esk, id('viewing_pk_ec')], undefined, S.send);
  t.step(id('combiner_input'), 'concat', ['ds_combiner', id('ss_ec'), id('ss_pq'), id('epk'), id('ct'), id('viewing_pk_ec'), id('ek')], undefined, S.combiner);
  t.step(id('ss'), 'sha3_256', [id('combiner_input')], undefined, S.combiner);
  t.step(id('offset_preimage'), 'concat', ['ds_offset', id('ss')], undefined, S.offset);
  t.step(id('offset_base'), 'sha256', [id('offset_preimage')], undefined, S.offset);
  t.step(id('offset'), 'scalar.range_check', [id('offset_base')], undefined, S.offset);
  if (t.get(id('offset')) === null) return id('offset');
  t.step(id('stealth_pk'), 'secp256k1.add_mul_g', [id('spending_pk'), id('offset')], undefined, S.send);
  t.step(id('stealth_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_pk')], undefined, S.address);
  t.step(id('stealth_address'), 'eth.address', [id('stealth_pk_uncompressed')], undefined, S.address);
  t.step(id('view_tag_preimage'), 'concat', ['ds_view_tag', id('ss')], undefined, S.viewTag);
  t.step(id('view_tag_digest'), 'sha256', [id('view_tag_preimage')], undefined, S.viewTag);
  t.step(id('view_tag'), 'byte_at', [id('view_tag_digest')], { index: 0 }, S.viewTag);
  t.step(id('ephemeral_pub_key'), 'concat', [id('epk'), id('ct')], undefined, S.send);

  return null;
}

/**
 * Section 2.5 scan of one announcement (ephemeral key, view tag, address held in steps), then the
 * one-time key. Stops at the first failing check and returns its id, or null on a match.
 */
export function hybridScan(
  t: Trace,
  p: HybridParams,
  ann: { ephemeralPubKey: string; viewTag: string; stealthAddress: string },
  pre = 'r.',
): string | null {
  const kem = { parameter_set: p.parameterSet };
  const id = (x: string): string => pre + x;
  const ok = (x: string): boolean => t.get(id(x)) === true;

  t.step(id('ephemeral_pub_key_length_ok'), 'bytes.length_check', [ann.ephemeralPubKey], { length: p.ephemeralPubKeyLength }, S.scan);
  if (!ok('ephemeral_pub_key_length_ok')) return id('ephemeral_pub_key_length_ok');
  t.step(id('epk'), 'slice', [ann.ephemeralPubKey], { start: 0, end: 33 }, S.scan);
  t.step(id('ct'), 'slice', [ann.ephemeralPubKey], { start: 33 }, S.scan);
  t.step(id('epk_ok'), 'secp256k1.point_check', [id('epk')], undefined, S.scan);
  if (!ok('epk_ok')) return id('epk_ok');
  t.step(id('ss_ec'), 'secp256k1.ecdh_x', ['viewing_sk_ec', id('epk')], undefined, S.scan);
  t.step(id('ss_pq'), 'mlkem.decaps', ['dk', id('ct')], kem, S.fips203 + ' Decaps (implicit rejection)');
  t.step(id('combiner_input'), 'concat', ['ds_combiner', id('ss_ec'), id('ss_pq'), id('epk'), id('ct'), 'viewing_pk_ec', 'ek'], undefined, S.combiner);
  t.step(id('ss'), 'sha3_256', [id('combiner_input')], undefined, S.combiner);
  t.step(id('view_tag_preimage'), 'concat', ['ds_view_tag', id('ss')], undefined, S.viewTag);
  t.step(id('view_tag_digest'), 'sha256', [id('view_tag_preimage')], undefined, S.viewTag);
  t.step(id('view_tag'), 'byte_at', [id('view_tag_digest')], { index: 0 }, S.viewTag);
  t.step(id('view_tag_ok'), 'eq', [id('view_tag'), ann.viewTag], undefined, S.scan);
  if (!ok('view_tag_ok')) return id('view_tag_ok');
  t.step(id('offset_preimage'), 'concat', ['ds_offset', id('ss')], undefined, S.offset);
  t.step(id('offset_base'), 'sha256', [id('offset_preimage')], undefined, S.offset);
  t.step(id('offset'), 'scalar.range_check', [id('offset_base')], undefined, S.offset);
  if (t.get(id('offset')) === null) return id('offset');
  t.step(id('stealth_pk'), 'secp256k1.add_mul_g', ['spending_pk', id('offset')], undefined, S.scan);
  t.step(id('stealth_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_pk')], undefined, S.address);
  t.step(id('stealth_address'), 'eth.address', [id('stealth_pk_uncompressed')], undefined, S.address);
  t.step(id('address_ok'), 'eq', [id('stealth_address'), ann.stealthAddress], undefined, S.scan);
  if (!ok('address_ok')) return id('address_ok');
  t.step(id('stealth_sk'), 'scalar.add_mod_n', ['spending_sk', id('offset')], undefined, S.stealthKey);
  t.step(id('stealth_sk_pk'), 'secp256k1.mul_g', [id('stealth_sk')], undefined, S.stealthKey);
  t.step(id('stealth_sk_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_sk_pk')], undefined, S.address);
  t.step(id('stealth_sk_address'), 'eth.address', [id('stealth_sk_pk_uncompressed')], undefined, S.address);
  t.step(id('stealth_sk_ok'), 'eq', [id('stealth_sk_address'), ann.stealthAddress], undefined, S.stealthKey);
  if (!ok('stealth_sk_ok')) return id('stealth_sk_ok');

  return null;
}

/** ERC-5564 scheme 1 keygen from a 64-byte seed `spending_sk || viewing_sk`. */
export function scheme1Keygen(t: Trace): void {
  t.step('spending_sk', 'slice', ['keygen_seed'], { start: 0, end: 32 }, S.e5564);
  t.step('viewing_sk', 'slice', ['keygen_seed'], { start: 32, end: 64 }, S.e5564);
  t.step('spending_pk', 'secp256k1.mul_g', ['spending_sk'], undefined, S.e5564);
  t.step('viewing_pk', 'secp256k1.mul_g', ['viewing_sk'], undefined, S.e5564);
  t.step('meta_address', 'concat', ['spending_pk', 'viewing_pk'], undefined, S.e5564 + ' (66-byte meta-address)');
}

export function scheme1Send(t: Trace, meta: string, pre = 's.'): string | null {
  const id = (x: string): string => pre + x;

  t.step(id('meta_length_ok'), 'bytes.length_check', [meta], { length: 66 }, S.e5564);
  if (t.get(id('meta_length_ok')) !== true) return id('meta_length_ok');
  t.step(id('spending_pk'), 'slice', [meta], { start: 0, end: 33 }, S.e5564);
  t.step(id('viewing_pk'), 'slice', [meta], { start: 33, end: 66 }, S.e5564);
  t.step(id('spending_pk_ok'), 'secp256k1.point_check', [id('spending_pk')], undefined, S.e5564);
  if (t.get(id('spending_pk_ok')) !== true) return id('spending_pk_ok');
  t.step(id('viewing_pk_ok'), 'secp256k1.point_check', [id('viewing_pk')], undefined, S.e5564);
  if (t.get(id('viewing_pk_ok')) !== true) return id('viewing_pk_ok');
  t.step(id('esk_ok'), 'scalar.check', ['esk'], undefined, S.e5564);
  if (t.get(id('esk_ok')) !== true) return id('esk_ok');
  t.step(id('epk'), 'secp256k1.mul_g', ['esk'], undefined, S.e5564);
  t.step(id('shared_point'), 'secp256k1.ecdh_compressed', ['esk', id('viewing_pk')], undefined, S.e5564 + ': s = esk * P_view (33-byte SEC1 compressed)');
  t.step(id('shared_hash'), 'keccak256', [id('shared_point')], undefined, S.e5564 + ': s_h = keccak256(s)');
  t.step(id('view_tag'), 'byte_at', [id('shared_hash')], { index: 0 }, S.e5564 + ': view tag = s_h[0]');
  t.step(id('offset'), 'scalar.range_check', [id('shared_hash')], undefined, S.e5564);
  if (t.get(id('offset')) === null) return id('offset');
  t.step(id('stealth_pk'), 'secp256k1.add_mul_g', [id('spending_pk'), id('offset')], undefined, S.e5564 + ': P_stealth = P_spend + s_h * G');
  t.step(id('stealth_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_pk')], undefined, S.address);
  t.step(id('stealth_address'), 'eth.address', [id('stealth_pk_uncompressed')], undefined, S.address);
  t.step(id('ephemeral_pub_key'), 'concat', [id('epk')], undefined, S.e5564);

  return null;
}

export function scheme1Scan(
  t: Trace,
  ann: { ephemeralPubKey: string; viewTag: string; stealthAddress: string },
  viewingSk = 'viewing_sk',
  pre = 'r.',
): string | null {
  const id = (x: string): string => pre + x;
  const ok = (x: string): boolean => t.get(id(x)) === true;

  t.step(id('epk_ok'), 'secp256k1.point_check', [ann.ephemeralPubKey], undefined, S.e5564);
  if (!ok('epk_ok')) return id('epk_ok');
  t.step(id('shared_point'), 'secp256k1.ecdh_compressed', [viewingSk, ann.ephemeralPubKey], undefined, S.e5564);
  t.step(id('shared_hash'), 'keccak256', [id('shared_point')], undefined, S.e5564);
  t.step(id('view_tag'), 'byte_at', [id('shared_hash')], { index: 0 }, S.e5564);
  t.step(id('view_tag_ok'), 'eq', [id('view_tag'), ann.viewTag], undefined, S.e5564);
  if (!ok('view_tag_ok')) return id('view_tag_ok');
  t.step(id('offset'), 'scalar.range_check', [id('shared_hash')], undefined, S.e5564);
  if (t.get(id('offset')) === null) return id('offset');
  t.step(id('stealth_pk'), 'secp256k1.add_mul_g', ['spending_pk', id('offset')], undefined, S.e5564);
  t.step(id('stealth_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_pk')], undefined, S.address);
  t.step(id('stealth_address'), 'eth.address', [id('stealth_pk_uncompressed')], undefined, S.address);
  t.step(id('address_ok'), 'eq', [id('stealth_address'), ann.stealthAddress], undefined, S.e5564);
  if (!ok('address_ok')) return id('address_ok');
  t.step(id('stealth_sk'), 'scalar.add_mod_n', ['spending_sk', id('offset')], undefined, S.e5564 + ': p_stealth = p_spend + s_h mod n');
  t.step(id('stealth_sk_pk'), 'secp256k1.mul_g', [id('stealth_sk')], undefined, S.e5564);
  t.step(id('stealth_sk_pk_uncompressed'), 'secp256k1.decompress', [id('stealth_sk_pk')], undefined, S.address);
  t.step(id('stealth_sk_address'), 'eth.address', [id('stealth_sk_pk_uncompressed')], undefined, S.address);
  t.step(id('stealth_sk_ok'), 'eq', [id('stealth_sk_address'), ann.stealthAddress], undefined, S.e5564);
  if (!ok('stealth_sk_ok')) return id('stealth_sk_ok');

  return null;
}

export const checksummed = (b: Uint8Array): string => checksumAddress(b);
