/**
 * Regenerates conformance/generated.json from this package. Run only when the suite itself changes:
 * `node conformance/generate.ts`. The file is frozen and reviewed like a vector file; an
 * implementation under test never regenerates it.
 */
import { checkConformanceComplete, runGenerator, writeAtomic } from './complete.ts';

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

import { fromHex, toHex } from '../src/bytes.ts';
import { computeStealthKey, generateKeys, generateStealthAddress } from '../src/index.ts';
import section2 from '../tests/vectors/section-2.json' with { type: 'json' };

const label = (s: string): Uint8Array => sha256(utf8ToBytes(`erc8441-conformance/v1/${s}`));
const seedA = fromHex(section2.vectors['V3-09'].given.keygen_seed);
const seedB = concatBytes(label('B/0'), label('B/1'), label('B/2'), label('B/3'));
const recipient = (seed: Uint8Array) => {
  const k = generateKeys(seed);

  return { seed: toHex(seed), metaAddress: toHex(k.metaAddress), trackingKey: toHex(k.trackingKey), spendingKey: toHex(k.masterKey) };
};
const A = recipient(seedA);
const B = recipient(seedB);

function pay(meta: string, tag: string) {
  const esk = label(`esk/${tag}`);
  const m = label(`m/${tag}`);
  const g = generateStealthAddress(fromHex(meta), { ephemeralSecretKey: esk, encapsulationRandomness: m });

  return { esk: toHex(esk), m: toHex(m), stealthAddress: g.stealthAddress, ephemeralPubKey: toHex(g.ephemeralPubKey), viewTag: g.viewTag };
}

const paymentsA = Array.from({ length: 8 }, (_, i) => {
  const p = pay(A.metaAddress, `A/${i}`);
  const sk = computeStealthKey(p.stealthAddress, fromHex(p.ephemeralPubKey), fromHex(A.trackingKey), fromHex(A.spendingKey));

  return { ...p, stealthKey: toHex(sk) };
});
const paymentB = pay(B.metaAddress, 'B/0');

runGenerator(() => {
  const text =
    JSON.stringify({ version: 1, generatedBy: 'erc8441-ts conformance/generate.ts', recipients: { A, B }, paymentsA, paymentB }, null, 1) + '\n';
  checkConformanceComplete(text);
  writeAtomic(new URL('./generated.json', import.meta.url), text);
  console.log('wrote conformance/generated.json');
});
