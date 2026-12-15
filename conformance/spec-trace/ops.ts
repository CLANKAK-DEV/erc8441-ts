/**
 * The operation vocabulary of the spec-trace vectors (see README.md in this folder).
 *
 * Every step of a trace is `value = op(args..., params)`. This file is the reference meaning of
 * each op, written straight on the primitives (noble curves, hashes and post-quantum). A Lean or
 * other FV harness implements the same ops and replays every step, comparing each value.
 *
 * Values: `Uint8Array` (hex in JSON), `number` (a byte, 0 to 255), `boolean` (a check), or
 * `null` (the step failed: a range check, an invalid scalar or point, or a null argument).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem1024, ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export type Value = Uint8Array | number | boolean | null;
export type Params = Record<string, string | number>;

export const N: bigint = secp256k1.Point.CURVE().n;
const G = secp256k1.Point.BASE;

export const OPS = [
  'input',
  'utf8',
  'slice',
  'concat',
  'sha256',
  'sha3_256',
  'keccak256',
  'byte_at',
  'eq',
  'neq',
  'bytes.length_check',
  'bytes.xor_byte',
  'bytes.reverse',
  'scalar.check',
  'scalar.range_check',
  'scalar.add_mod_n',
  'scalar.mod_n',
  'secp256k1.point_check',
  'secp256k1.mul_g',
  'secp256k1.ecdh_x',
  'secp256k1.ecdh_compressed',
  'secp256k1.ecdh_uncompressed',
  'secp256k1.add_mul_g',
  'secp256k1.decompress',
  'eth.address',
  'mlkem.ek_check',
  'mlkem.keygen_internal.ek',
  'mlkem.keygen_internal.dk',
  'mlkem.encaps_internal.ct',
  'mlkem.encaps_internal.ss',
  'mlkem.decaps',
] as const;
export type Op = (typeof OPS)[number];

const MLKEM = {
  'ML-KEM-768': { impl: ml_kem768, k: 3 },
  'ML-KEM-1024': { impl: ml_kem1024, k: 4 },
} as const;
type ParameterSet = keyof typeof MLKEM;

export const hex = (b: Uint8Array): string => '0x' + bytesToHex(b);
export const unhex = (s: string): Uint8Array => hexToBytes(s.startsWith('0x') ? s.slice(2) : s);
export const big = (b: Uint8Array): bigint => (b.length === 0 ? 0n : BigInt(hex(b)));
export const be32 = (v: bigint): Uint8Array => hexToBytes(v.toString(16).padStart(64, '0'));

function bytes(v: Value, what: string): Uint8Array {
  if (!(v instanceof Uint8Array)) {
    throw new Error(what + ' must be bytes');
  }

  return v;
}

function mlkem(params: Params): { impl: typeof ml_kem768; k: number } {
  const set = params.parameter_set as ParameterSet;
  const entry = MLKEM[set];

  if (entry === undefined) {
    throw new Error('unknown ML-KEM parameter set ' + String(params.parameter_set));
  }

  return entry;
}

function isScalar(b: Uint8Array): boolean {
  if (b.length !== 32) {
    return false;
  }

  const v = big(b);

  return v > 0n && v < N;
}

function point(b: Uint8Array): ReturnType<typeof secp256k1.Point.fromBytes> | null {
  if (b.length !== 33 || (b[0] !== 0x02 && b[0] !== 0x03)) {
    return null;
  }

  try {
    return secp256k1.Point.fromBytes(b);
  } catch {
    return null;
  }
}

/** FIPS 203 section 7.2 encapsulation key check for module rank k. */
function ekCheck(ek: Uint8Array, k: number): boolean {
  if (ek.length !== 384 * k + 32) {
    return false;
  }

  for (let i = 0; i < 384 * k; i += 3) {
    const b0 = ek[i]!;
    const b1 = ek[i + 1]!;
    const b2 = ek[i + 2]!;

    if ((b0 | ((b1 & 0x0f) << 8)) >= 3329 || ((b1 >> 4) | (b2 << 4)) >= 3329) {
      return false;
    }
  }

  return true;
}

/** Evaluate one op. `input` steps carry their value and are never evaluated here. */
export function evaluate(op: Op, args: Value[], params: Params = {}): Value {
  if (op === 'input') {
    throw new Error('input steps carry their value');
  }

  if (op === 'utf8') {
    return utf8ToBytes(String(params.text));
  }

  if (args.some((a) => a === null)) {
    return null;
  }

  switch (op) {
    case 'slice': {
      const x = bytes(args[0]!, 'slice arg');
      const end = params.end === undefined ? x.length : Number(params.end);

      return x.slice(Number(params.start), end);
    }
    case 'concat':
      return concatBytes(...args.map((a, i) => bytes(a, 'concat arg ' + i)));
    case 'sha256':
      return sha256(bytes(args[0]!, 'sha256 arg'));
    case 'sha3_256':
      return sha3_256(bytes(args[0]!, 'sha3_256 arg'));
    case 'keccak256':
      return keccak_256(bytes(args[0]!, 'keccak256 arg'));
    case 'byte_at':
      return bytes(args[0]!, 'byte_at arg')[Number(params.index)]!;
    case 'eq': {
      const [a, b] = args;

      if (a instanceof Uint8Array && b instanceof Uint8Array) {
        return a.length === b.length && a.every((x, i) => x === b[i]);
      }

      return a === b;
    }
    case 'neq':
      return evaluate('eq', args, params) === false;
    case 'bytes.length_check':
      return bytes(args[0]!, 'length_check arg').length === Number(params.length);
    case 'bytes.xor_byte': {
      const x = bytes(args[0]!, 'xor_byte arg').slice();
      const at = Number(params.index);

      x[at] = x[at]! ^ Number(params.mask);

      return x;
    }
    case 'bytes.reverse':
      return bytes(args[0]!, 'reverse arg').slice().reverse();
    case 'scalar.check':
      return isScalar(bytes(args[0]!, 'scalar.check arg'));
    case 'scalar.range_check': {
      const b = bytes(args[0]!, 'range_check arg');

      return isScalar(b) ? b.slice() : null;
    }
    case 'scalar.add_mod_n': {
      const sum = (big(bytes(args[0]!, 'add a')) + big(bytes(args[1]!, 'add b'))) % N;

      return sum === 0n ? null : be32(sum);
    }
    case 'scalar.mod_n': {
      const r = big(bytes(args[0]!, 'mod_n arg')) % N;

      return r === 0n ? null : be32(r);
    }
    case 'secp256k1.point_check':
      return point(bytes(args[0]!, 'point_check arg')) !== null;
    case 'secp256k1.mul_g': {
      const k = bytes(args[0]!, 'mul_g arg');

      return isScalar(k) ? G.multiply(big(k)).toBytes(true) : null;
    }
    case 'secp256k1.ecdh_x':
    case 'secp256k1.ecdh_compressed':
    case 'secp256k1.ecdh_uncompressed': {
      const k = bytes(args[0]!, 'ecdh sk');
      const p = point(bytes(args[1]!, 'ecdh pk'));

      if (!isScalar(k) || p === null) {
        return null;
      }

      const shared = p.multiply(big(k));

      if (op === 'secp256k1.ecdh_uncompressed') {
        return shared.toBytes(false);
      }

      const compressed = shared.toBytes(true);

      return op === 'secp256k1.ecdh_x' ? compressed.slice(1) : compressed;
    }
    case 'secp256k1.add_mul_g': {
      const p = point(bytes(args[0]!, 'add_mul_g point'));
      const s = bytes(args[1]!, 'add_mul_g scalar');

      if (p === null || !isScalar(s)) {
        return null;
      }

      const sum = p.add(G.multiply(big(s)));

      return sum.is0() ? null : sum.toBytes(true);
    }
    case 'secp256k1.decompress': {
      const p = point(bytes(args[0]!, 'decompress arg'));

      return p === null ? null : p.toBytes(false);
    }
    case 'eth.address': {
      const u = bytes(args[0]!, 'address arg');

      if (u.length !== 65 || u[0] !== 0x04) {
        return null;
      }

      return keccak_256(u.slice(1)).slice(12);
    }
    case 'mlkem.ek_check':
      return ekCheck(bytes(args[0]!, 'ek'), mlkem(params).k);
    case 'mlkem.keygen_internal.ek':
    case 'mlkem.keygen_internal.dk': {
      const { impl } = mlkem(params);
      const seed = concatBytes(bytes(args[0]!, 'd'), bytes(args[1]!, 'z'));

      if (seed.length !== 64) {
        return null;
      }

      const { publicKey, secretKey } = impl.keygen(seed);

      return op === 'mlkem.keygen_internal.ek' ? publicKey : secretKey;
    }
    case 'mlkem.encaps_internal.ct':
    case 'mlkem.encaps_internal.ss': {
      const { impl, k } = mlkem(params);
      const ek = bytes(args[0]!, 'ek');
      const m = bytes(args[1]!, 'm');

      if (!ekCheck(ek, k) || m.length !== 32) {
        return null;
      }

      const { cipherText, sharedSecret } = impl.encapsulate(ek, m);

      return op === 'mlkem.encaps_internal.ct' ? cipherText : sharedSecret;
    }
    case 'mlkem.decaps': {
      const { impl, k } = mlkem(params);
      const dk = bytes(args[0]!, 'dk');
      const ct = bytes(args[1]!, 'ct');
      const ctLength = k === 3 ? 1088 : 1568;

      if (dk.length !== 768 * k + 96 || ct.length !== ctLength) {
        return null;
      }

      return impl.decapsulate(ct, dk);
    }
  }

  throw new Error('unknown op ' + String(op));
}

/** JSON form of a value. */
export function encodeValue(v: Value): string | number | boolean | null {
  return v instanceof Uint8Array ? hex(v) : v;
}

/** In-memory form of a JSON value. Strings are always 0x hex. */
export function decodeValue(v: string | number | boolean | null): Value {
  return typeof v === 'string' ? unhex(v) : v;
}
