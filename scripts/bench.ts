/**
 * Short benchmark of scheme 3 (this package) next to scheme 1 (bench/classic.ts, baseline only).
 * Run: node scripts/bench.ts [runs=5]
 *
 * One thread, wall clock, median over the runs. Prints Markdown, writes no file. The full benchmark
 * with 10,000 announcements and sizes is bench/run.ts.
 */
import { arch, cpus, loadavg, platform } from 'node:os';

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

import { classicGenerate, classicKeys, classicScan, classicScanner, type ClassicAnnouncement } from '../bench/classic.ts';
import { bigIntToBytes, bytesToBigInt } from '../src/bytes.ts';
import { addressOfPoint } from '../src/curve.ts';
import {
  bindScanner,
  computeStealthKey,
  decodeMetaAddress,
  encodeAnnounce,
  generateRandomKeys,
  generateStealthAddress,
  scanAnnouncements,
  type AnnouncementFields,
} from '../src/index.ts';

const RUNS = Number(process.argv[2] ?? 5);
const OPS = 200;
const LOG = 1000;
const OTHERS = 20;

if (!Number.isInteger(RUNS) || RUNS < 1) {
  throw new Error('runs must be a positive integer');
}

const loadStart = loadavg()[0]!;

type Stat = { median: number; min: number; max: number };

/** Milliseconds per call of `body(i)`, `count` calls per run, after one warm-up run. */
function measure(count: number, body: (i: number) => unknown): Stat {
  const runs: number[] = [];

  for (let run = -1; run < RUNS; run++) {
    const start = process.hrtime.bigint();

    for (let i = 0; i < count; i++) body(i);

    if (run >= 0) runs.push(Number(process.hrtime.bigint() - start) / 1e6 / count);
  }

  runs.sort((a, b) => a - b);

  const middle = runs.length >> 1;

  return { median: runs.length % 2 === 1 ? runs[middle]! : (runs[middle - 1]! + runs[middle]!) / 2, min: runs[0]!, max: runs.at(-1)! };
}

function check(ok: boolean, what: string): void {
  if (!ok) throw new Error(`benchmark check failed: ${what}`);
}

// Scheme 3: one payment to the scanning recipient, the rest to others.
const mine = generateRandomKeys();
const meta = decodeMetaAddress(mine.metaAddress);
const others = Array.from({ length: OTHERS }, () => generateRandomKeys().metaAddress);
const log: AnnouncementFields[] = Array.from({ length: LOG }, (_, i) => {
  const g = generateStealthAddress(i === LOG / 2 ? mine.metaAddress : others[i % OTHERS]!);

  return { schemeId: 3, stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: Uint8Array.of(g.viewTag) };
});
const paid = log[LOG / 2]!;
const scanner = bindScanner(mine.trackingKey, meta);

// Scheme 1, the same shape.
const mine1 = classicKeys();
const others1 = Array.from({ length: OTHERS }, () => classicKeys().metaAddress);
const log1: ClassicAnnouncement[] = Array.from({ length: LOG }, (_, i) => {
  const g = classicGenerate(i === LOG / 2 ? mine1.metaAddress : others1[i % OTHERS]!);

  return { stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: Uint8Array.of(g.viewTag) };
});
const paid1 = log1[LOG / 2]!;
const scanner1 = classicScanner(mine1);

/** ERC-5564 scheme 1 computeStealthKey, with the same check against the address as scheme 3. */
function classicStealthKey(a: ClassicAnnouncement): Uint8Array {
  const shared = bytesToBigInt(keccak_256(secp256k1.getSharedSecret(mine1.viewingKey, a.ephemeralPubKey, true)));
  const key = (bytesToBigInt(mine1.spendingKey) + shared) % secp256k1.Point.CURVE().n;

  check(addressOfPoint(secp256k1.Point.BASE.multiply(key)) === a.stealthAddress, 'scheme 1 key controls the address');

  return bigIntToBytes(key, 32);
}

const announce = (schemeId: number, a: { stealthAddress: string | Uint8Array; ephemeralPubKey: Uint8Array; metadata: Uint8Array }): string =>
  encodeAnnounce({ schemeId, stealthAddress: a.stealthAddress, ephemeralPubKey: a.ephemeralPubKey, metadata: a.metadata });

check(scanAnnouncements(scanner, log).length === 1, 'scheme 3 scan finds the one payment');
check(log1.filter((a) => classicScan(scanner1, a) !== null).length === 1, 'scheme 1 scan finds the one payment');

const rows: [string, Stat, Stat][] = [
  ['generate (one stealth address)', measure(OPS, () => classicGenerate(mine1.metaAddress)), measure(OPS, () => generateStealthAddress(mine.metaAddress))],
  ['announce (build the calldata)', measure(OPS, (i) => announce(1, log1[i]!)), measure(OPS, (i) => announce(3, { ...log[i]! }))],
  [`scan (${LOG.toLocaleString('en-US')} announcements)`, measure(1, () => log1.filter((a) => classicScan(scanner1, a) !== null)), measure(1, () => scanAnnouncements(scanner, log))],
  ['one-time key (one payment)', measure(OPS, () => classicStealthKey(paid1)), measure(OPS, () => computeStealthKey(paid.stealthAddress, paid.ephemeralPubKey, mine.trackingKey, mine.masterKey))],
];

const ms = (x: number): string => (x >= 100 ? x.toFixed(0) : x >= 1 ? x.toFixed(2) : x.toFixed(4));
const cell = (s: Stat): string => `${ms(s.median)} (${ms(s.min)} to ${ms(s.max)})`;

console.log(`Node ${process.version}, ${platform()} ${arch()}, ${cpus()[0]?.model ?? 'unknown CPU'}`);
console.log(`${RUNS} runs after one warm-up run, one thread, load average ${loadStart.toFixed(1)} at the start and ${loadavg()[0]!.toFixed(1)} at the end`);
console.log('');
console.log('| Operation | Scheme 1, ms | Scheme 3, ms | Scheme 3 / scheme 1 |');
console.log('| --- | ---: | ---: | ---: |');

for (const [name, one, three] of rows) {
  console.log(`| ${name} | ${cell(one)} | ${cell(three)} | ${(three.median / one.median).toFixed(2)} |`);
}
