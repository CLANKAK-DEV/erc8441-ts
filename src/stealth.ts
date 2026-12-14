import { secp256k1 } from '@noble/curves/secp256k1.js';

import { bigIntToBytes, bytesToBigInt, type Hex } from './bytes.ts';
import { SCALAR_LENGTH } from './constants.ts';
import { addressOfPoint, assertScalar, CURVE_ORDER, requireCompressedPoint } from './curve.ts';
import { offsetFromSecret } from './offset.ts';

/**
 * `stealth_pk = spending_pk + H(ss)*G`, as an address. `null` when `H(ss)` fails its range check
 * or the sum is the point at infinity (sender: draw again, scanner: skip).
 */
export function deriveStealthAddress(spendingPublicKey: Uint8Array, sharedSecret: Uint8Array): Hex | null {
  const spendingPoint = requireCompressedPoint(spendingPublicKey, 'spending public key');
  const offset = offsetFromSecret(sharedSecret);

  if (offset === null) {
    return null;
  }

  const stealthPoint = spendingPoint.add(secp256k1.Point.BASE.multiply(offset));

  return stealthPoint.is0() ? null : addressOfPoint(stealthPoint);
}

/** `stealth_sk = (spending_sk + H(ss)) mod n`, 32 bytes. `null` when `H(ss)` fails its range check or the key would be zero. */
export function deriveStealthKey(spendingKey: Uint8Array, sharedSecret: Uint8Array): Uint8Array | null {
  assertScalar(spendingKey, 'spending key');

  const offset = offsetFromSecret(sharedSecret);

  if (offset === null) {
    return null;
  }

  const key = (bytesToBigInt(spendingKey) + offset) % CURVE_ORDER;

  // The address path returns null when stealth_pk is the point at infinity, which is the same event
  // as stealth_sk = 0. Return null here too, so both paths agree (odds are about 2^-256).
  return key === 0n ? null : bigIntToBytes(key, SCALAR_LENGTH);
}
