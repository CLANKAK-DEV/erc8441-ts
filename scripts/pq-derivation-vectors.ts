/**
 * Deterministic generator: ERC-8441 scheme 3 meta-address from a BIP-39 seed via two candidate
 * post-quantum key-derivation conventions, for cross-checking between wallet teams.
 *
 *   Path A  SLIP-0010, every step hardened, own master key string (the shape of
 *           ethereum/lean-sphincs PR 117, applied to ERC-8441 with the choices listed in CHOICES_A).
 *   Path B  SLIP-0027 (SLIP-0021 nodes), scheme below the account (src/slip0027-stealth.ts, provisional).
 *
 * This file uses erc8441-ts and the @noble / @scure libraries. The independent second
 * implementation is assets/pq-derivation-cross-check/generate.py (Python standard library, the
 * cryptography package and the openssl CLI). Both must agree on every value; the test
 * tests/pq-derivation-cross-check.test.ts and generate.py --check enforce it.
 *
 * Usage:
 *   node scripts/pq-derivation-vectors.ts          write vectors.json and VECTORS.md
 *   node scripts/pq-derivation-vectors.ts --print  print the JSON only
 */
import { writeFileSync } from 'node:fs';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { mnemonicToSeedSync } from '@scure/bip39';

import {
  createScanner,
  generateKeys,
  generateStealthAddress,
  metaAddressToUri,
  decodeMetaAddress,
  scanAnnouncement,
  slip0027StealthFromPhrase,
  slip21NodeAt,
} from '../src/index.ts';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HARDENED = 0x80000000;
const hex = (b: Uint8Array): string => bytesToHex(b);
const big = (b: Uint8Array): bigint => BigInt('0x' + (bytesToHex(b) || '0'));
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
const ser32 = (i: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, i >>> 0, false);
  return b;
};

export const CHOICES_A = {
  masterKeyString: 'ERC-8441 seed',
  coinType: 100000060,
  path: "m / 44' / 100000060' / account' / 0' / index' / role' [ / input' ]",
  roles: "index'/0' = spending scalar; index'/1' = viewing node; viewing node/0' = viewing_ec scalar, /1' = d, /2' = z",
};

type Node = { k: Uint8Array; c: Uint8Array };

function aMaster(seed: Uint8Array, masterKeyString: string): Node {
  const I = hmac(sha512, utf8ToBytes(masterKeyString), seed);
  return { k: I.slice(0, 32), c: I.slice(32) };
}

function aChild(parent: Node, i: number): Node {
  if (!Number.isInteger(i) || i < 0 || i >= HARDENED) throw new Error('index must be below 2^31');
  const I = hmac(sha512, parent.c, cat(new Uint8Array([0]), parent.k, ser32(HARDENED + i)));
  return { k: I.slice(0, 32), c: I.slice(32) };
}

/** Hardened child taken as a secp256k1 scalar; out-of-range IL retried with SLIP-0010's 0x01 || IR || ser32(i) rule. */
function aChildScalar(parent: Node, i: number): { k: Uint8Array; retries: number } {
  let data = cat(new Uint8Array([0]), parent.k, ser32(HARDENED + i));
  for (let retries = 0; retries < 256; retries++) {
    const I = hmac(sha512, parent.c, data);
    const IL = I.slice(0, 32);
    const v = big(IL);
    if (v >= 1n && v < N) return { k: IL, retries };
    data = cat(new Uint8Array([1]), I.slice(32), ser32(HARDENED + i));
  }
  throw new Error('no valid scalar');
}

function aPath(seed: Uint8Array, masterKeyString: string, indices: number[]): { node: Node; trail: Node[] } {
  let node = aMaster(seed, masterKeyString);
  const trail = [node];
  for (const i of indices) { node = aChild(node, i); trail.push(node); }
  return { node, trail };
}

function finish(spend: Uint8Array, view: Uint8Array, d: Uint8Array, z: Uint8Array) {
  const seed8441 = cat(spend, view, d, z);
  const keys = generateKeys(seed8441);
  const meta = decodeMetaAddress(keys.metaAddress);
  return {
    keys,
    out: {
      spendingScalar: hex(spend),
      viewingScalar: hex(view),
      kemD: hex(d),
      kemZ: hex(z),
      seed8441: hex(seed8441),
      spendingPublicKey: hex(meta.spendingPublicKey),
      viewingPublicKey: hex(meta.viewingPublicKey),
      encapsulationKeySha256: hex(sha256(meta.encapsulationKey)),
      metaAddressLength: keys.metaAddress.length,
      metaAddressKeccak256: hex(keccak_256(keys.metaAddress)),
      metaAddress: metaAddressToUri(meta, 'eth'),
    },
  };
}

export function pathA(seed: Uint8Array, account: number, index: number, opts: { masterKeyString?: string; coinType?: number } = {}) {
  const mks = opts.masterKeyString ?? CHOICES_A.masterKeyString;
  const coin = opts.coinType ?? CHOICES_A.coinType;
  const levels = [44, coin, account, 0, index];
  const { node: idx, trail } = aPath(seed, mks, levels);
  const spend = aChildScalar(idx, 0);
  const viewNode = aChild(idx, 1);
  const view = aChildScalar(viewNode, 0);
  const d = aChild(viewNode, 1).k;
  const z = aChild(viewNode, 2).k;
  const names = ['m', "44'", coin + "'", account + "'", "0'", index + "'"];
  const f = finish(spend.k, view.k, d, z);
  return {
    keys: f.keys,
    out: {
      path: names.join('/'),
      intermediate: trail.map((n, j) => ({ node: names.slice(0, j + 1).join('/'), k: hex(n.k), c: hex(n.c) })),
      viewingNode: { node: names.join('/') + "/1'", k: hex(viewNode.k), c: hex(viewNode.c) },
      retries: { spending: spend.retries, viewing: view.retries },
      ...f.out,
    },
  };
}

export function pathB(mnemonic: string, passphrase: string, seed: Uint8Array, account: number, index: number) {
  const r = slip0027StealthFromPhrase(mnemonic, { experimental: true, passphrase, account, index });
  const master = slip21NodeAt(seed, []);
  const f = finish(r.spendingScalar, r.viewingScalar, r.kemSeed.slice(0, 32), r.kemSeed.slice(32));
  if (hex(f.keys.metaAddress) !== hex(r.metaAddress)) throw new Error('slip0027-stealth and generateKeys disagree');
  return {
    keys: f.keys,
    out: {
      paths: {
        viewIndexNode: ['m', ...r.paths.viewIndexNode],
        spendingScalar: ['m', ...r.paths.spendingScalar],
        viewingScalar: ['m', ...r.paths.viewingScalar],
        kemD: ['m', ...r.paths.kemD],
        kemZ: ['m', ...r.paths.kemZ],
      },
      intermediate: { slip21MasterNode: hex(master), viewIndexNode: hex(r.viewIndexNode) },
      retries: r.retries,
      ...f.out,
    },
  };
}

export const CASES = [
  { id: 'abandon-about', mnemonic: [...Array(11).fill('abandon'), 'about'].join(' '), passphrase: '', note: 'BIP-39 all-zero entropy, 12 words, no passphrase' },
  { id: 'abandon-art', mnemonic: [...Array(23).fill('abandon'), 'art'].join(' '), passphrase: '', note: 'BIP-39 all-zero entropy, 24 words, no passphrase (mnemonic of the lean-sphincs PR 117 vectors)' },
  { id: 'legal-winner', mnemonic: 'legal winner thank year wave sausage worth useful legal winner thank yellow', passphrase: 'TREZOR', note: 'official BIP-39 vector (trezor/python-mnemonic vectors.json), 12 words, passphrase TREZOR' },
  { id: 'hamster', mnemonic: 'hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length', passphrase: 'TREZOR', note: 'official BIP-39 vector, 24 words, passphrase TREZOR' },
];

/** Engine self-checks against published vectors (SLIP-0010 ed25519 vector 1, lean-sphincs PR 117 section 6). */
export function engineChecks(): Record<string, string> {
  const s10 = new Uint8Array(16).map((_, i) => i);
  const m = aMaster(s10, 'ed25519 seed');
  const got = aPath(s10, 'ed25519 seed', [0, 1, 2, 2, 1000000000]).trail.map((n) => hex(n.k));
  const want = [
    '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7',
    '68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3',
    'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2',
    '92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9',
    '30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662',
    '8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793',
  ];
  if (hex(m.c) !== '90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb' || got.join() !== want.join()) {
    throw new Error('SLIP-0010 ed25519 vector 1 mismatch');
  }
  const a24 = [...Array(23).fill('abandon'), 'art'].join(' ');
  const glory = 'glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin';
  const S = (ph: string, pass: string, acct: number, idx: number) =>
    hex(aPath(mnemonicToSeedSync(ph, pass), 'leanSPHINCS seed', [44, 1272979177, acct, 0, idx]).node.k);
  const lean: [string, string][] = [
    [S(a24, '', 0, 0), 'ad9076460962590fbd4e39a37898910797be2eec6f54bbb63e0e3ade003e9b31'],
    [S(a24, '', 1, 0), 'd3ff20db0ed8319c0eaa183ec5169744c8424efc875833f4313415ff9cc830cc'],
    [S(a24, '', 0, 1), '24d62e53ffc5d114eb1e59cba841cb93432db4b6ba1bb31b0074367e138dd54f'],
    [S(a24, 'TREZOR', 0, 0), '96ebd446be37f3131aad58b8ff136d0b759ad3cbc4bb4b21b0ab5d066c9545e7'],
    [S(glory, '', 0, 0), '5a7ecca605dd48c236fd92467a693b12faa2914f8a649392cedd7db27b0306a5'],
  ];
  if (lean.some(([g, w]) => g !== w)) throw new Error('lean-sphincs PR 117 vector mismatch');
  return {
    slip0010Ed25519Vector1: '6 of 6 private keys and the master chain code match (hardened engine of path A)',
    leanSphincsPr117: '5 of 5 S values of section 6 match (path A engine with "leanSPHINCS seed" and 1272979177)',
  };
}

/** Recovery break: a payment to the path A meta-address, scanned by a wallet restored with path B, and vice versa. */
export function recoveryBreak() {
  const c = CASES[0]!;
  const seed = mnemonicToSeedSync(c.mnemonic, c.passphrase);
  const a = pathA(seed, 0, 0);
  const b = pathB(c.mnemonic, c.passphrase, seed, 0, 0);
  const a60 = pathA(seed, 0, 0, { coinType: 60 });
  const testing = {
    ephemeralSecretKey: sha256(utf8ToBytes('erc8441 pq derivation cross-check esk')),
    encapsulationRandomness: sha256(utf8ToBytes('erc8441 pq derivation cross-check m')),
  };
  const sent = generateStealthAddress(a.keys.metaAddress, testing);
  const ann = { schemeId: sent.schemeId, stealthAddress: sent.stealthAddress, ephemeralPubKey: sent.ephemeralPubKey, metadata: new Uint8Array([sent.viewTag]) };
  const scan = (k: ReturnType<typeof pathA>['keys']) => scanAnnouncement(createScanner(k.trackingKey, decodeMetaAddress(k.metaAddress).spendingPublicKey), ann) !== null;
  return {
    mnemonic: c.id,
    metaAddressKeccak256: {
      pathA: a.out.metaAddressKeccak256,
      pathA_coinType60: a60.out.metaAddressKeccak256,
      pathB: b.out.metaAddressKeccak256,
    },
    allDistinct: new Set([a.out.metaAddressKeccak256, a60.out.metaAddressKeccak256, b.out.metaAddressKeccak256]).size === 3,
    payment: {
      note: 'single implementation (erc8441-ts); fixed test randomness esk = sha256("erc8441 pq derivation cross-check esk"), m = sha256("erc8441 pq derivation cross-check m")',
      sentTo: 'pathA meta-address',
      stealthAddress: sent.stealthAddress,
      viewTag: sent.viewTag,
      foundByPathA: scan(a.keys),
      foundByPathA_coinType60: scan(a60.keys),
      foundByPathB: scan(b.keys),
    },
  };
}

export function build() {
  return {
    title: 'ERC-8441 scheme 3 meta-address from a BIP-39 seed: two candidate PQ derivation paths, cross-check vectors',
    status: 'provisional test vectors for discussion; neither path is final; not a proposal of labels',
    generatedBy: ['erc8441-ts scripts/pq-derivation-vectors.ts (@noble/hashes, @noble/curves, @noble/post-quantum, @scure/bip39)', 'assets/pq-derivation-cross-check/generate.py (hashlib, hmac, cryptography, openssl 3.5 ML-KEM-768)'],
    pathA: {
      name: 'SLIP-0010 hardened-only with an own master key string (shape of ethereum/lean-sphincs PR 117 head ec79e470)',
      ...CHOICES_A,
      secp256k1Scalar: 'IL of the hardened child used directly; if IL = 0 or IL >= n, retry with I = HMAC-SHA512(c_parent, 0x01 || IR || ser32(i)) as SLIP-0010 does for secp256k1',
      viewingNode: "k || c of index'/1' determines viewing_ec, d and z of one meta-address and no spending key",
    },
    pathB: {
      name: 'SLIP-0027 on SLIP-0021 nodes, scheme below account (erc8441-ts src/slip0027-stealth.ts, behind { experimental: true })',
      slip0027: 'satoshilabs/slips slip-0027.md 059d2025',
      pathShape: 'm / "SLIP-9999" / "60" / account / "erc-8441" / index / role / scheme label / input label',
      inputs: 'spend/secp256k1/sk, view/secp256k1/sk, view/ML-KEM-768/d, view/ML-KEM-768/z; secp256k1 retry appends "1", "2", ... after sk',
      viewingNode: 'the 64-byte SLIP-0021 node at .../index/view determines viewing_ec, d and z of one meta-address and no spending key',
    },
    keygen: 'seed_8441 = spending || viewing_ec || d || z (128 bytes) through ERC-8441 section 2.1 unchanged; metaAddress = spending_pk(33) || viewing_pk_ec(33) || ek(1184) = 1250 bytes, shown as st:eth:0x...',
    engineChecks: engineChecks(),
    cases: CASES.map((c) => {
      const seed = mnemonicToSeedSync(c.mnemonic, c.passphrase);
      return {
        id: c.id,
        note: c.note,
        mnemonic: c.mnemonic,
        words: c.mnemonic.split(' ').length,
        passphrase: c.passphrase,
        account: 0,
        index: 0,
        bip39Seed: hex(seed),
        pathA: pathA(seed, 0, 0).out,
        pathB: pathB(c.mnemonic, c.passphrase, seed, 0, 0).out,
      };
    }),
    recoveryBreak: recoveryBreak(),
  };
}

const isMain = import.meta.url === new URL(process.argv[1] ?? '', 'file://').href || process.argv[1]?.endsWith('pq-derivation-vectors.ts');
if (isMain) {
  const v = build();
  const text = JSON.stringify(v, null, 2) + '\n';
  if (process.argv.includes('--print')) {
    process.stdout.write(text);
  } else {
    const dir = new URL('../assets/pq-derivation-cross-check/', import.meta.url);
    writeFileSync(new URL('vectors.json', dir), text);
    process.stdout.write('wrote assets/pq-derivation-cross-check/vectors.json\n');
  }
}
