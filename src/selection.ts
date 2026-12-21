import { toHex, type Hex } from './bytes.ts';
import { POINT_LENGTH } from './constants.ts';
import { checksumAddress, parseCompressedPoint } from './curve.ts';
import { StealthError } from './errors.ts';
import { decodeMetaAddress } from './meta.ts';
import { addressBytes, normalizeSchemeId, scanAnnouncement, type AnnouncementFields, type Match, type Scanner } from './scanner.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/**
 * ERC-6538 entries a sender has just read for one registrant, keyed by `schemeId`. `null`, an empty
 * value or a missing key all mean unregistered (ERC-8441 section 2.3).
 */
export type RegistryEntries = ReadonlyMap<number, Uint8Array | null>;

export type SuiteChoice = { suite: HybridSuite; metaAddress: Uint8Array };

/** ERC-5564 `schemeId` 1: classical secp256k1, no KEM. Offers no post-quantum privacy. */
export const CLASSICAL_SCHEME_ID = 1;

/** A classical schemeId 1 choice: `spending_pk(33) || viewing_pk(33)`. Only with `allowClassicalFallback`. */
export type ClassicalChoice = { suite: null; schemeId: typeof CLASSICAL_SCHEME_ID; metaAddress: Uint8Array };

export type SelectOptions = {
  /**
   * Allow paying the recipient's schemeId 1 entry when no hybrid suite in `preference` is usable.
   * Default false: a sender never silently drops to classical privacy.
   */
  allowClassicalFallback?: boolean;
};

function isClassicalMetaAddress(value: Uint8Array): boolean {
  return (
    value.length === 2 * POINT_LENGTH &&
    parseCompressedPoint(value.slice(0, POINT_LENGTH)) !== null &&
    parseCompressedPoint(value.slice(POINT_LENGTH)) !== null
  );
}

/**
 * Sender-side scheme selection from a fresh registry read. Walks `preference` in order and returns
 * the first suite whose entry is non-empty and decodes as a valid meta-address of that suite.
 * An entry the recipient cleared (retired) is never chosen. A malformed hybrid entry is skipped in
 * favour of a later hybrid suite, so one bad entry cannot block payment under another hybrid suite.
 *
 * No downgrade (pattern from z0r0z/tacit PR 263): skipping is allowed only between hybrid suites.
 * When no hybrid suite is usable, the classical schemeId 1 entry is used only with
 * `allowClassicalFallback: true`. Without it, a recipient that published a hybrid entry (even a
 * malformed one) and a schemeId 1 entry makes this throw `downgrade-refused` instead of quietly
 * paying with classical privacy; a recipient with no hybrid entry at all gives `null`.
 *
 * A non-empty hybrid entry that fails decoding still counts as registered. If nothing usable is
 * left (no valid later hybrid suite and no schemeId 1 entry to refuse), this throws
 * `invalid-meta-address` so a wallet can say "this entry is broken" instead of "no stealth address".
 * Only an absent or empty entry gives `null`.
 *
 * This only helps a sender that reads the registry. A copy cached earlier is not invalidated by a
 * clear, so recipients keep scanning retired suites (see {@link createScannerSet}).
 */
export function selectSuite(entries: RegistryEntries, preference?: readonly HybridSuite[], options?: { allowClassicalFallback?: false }): SuiteChoice | null;
export function selectSuite(entries: RegistryEntries, preference: readonly HybridSuite[] | undefined, options: SelectOptions): SuiteChoice | ClassicalChoice | null;
export function selectSuite(entries: RegistryEntries, preference: readonly HybridSuite[] = [SCHEME_3], options: SelectOptions = {}): SuiteChoice | ClassicalChoice | null {
  let hybridPublished = false;

  for (const suite of preference) {
    const value = entries.get(suite.schemeId);

    if (value === null || value === undefined || value.length === 0) {
      continue;
    }

    hybridPublished = true;

    try {
      decodeMetaAddress(value, suite);
    } catch (error) {
      if (error instanceof StealthError) {
        continue;
      }

      throw error;
    }

    return { suite, metaAddress: value.slice() };
  }

  const classical = entries.get(CLASSICAL_SCHEME_ID);

  if (classical === null || classical === undefined || classical.length === 0 || !isClassicalMetaAddress(classical)) {
    if (hybridPublished) {
      throw new StealthError('invalid-meta-address', 'the recipient registered a hybrid entry that does not decode, and there is no other usable entry');
    }

    return null;
  }

  if (options.allowClassicalFallback === true) {
    return { suite: null, schemeId: CLASSICAL_SCHEME_ID, metaAddress: classical.slice() };
  }

  if (hybridPublished) {
    throw new StealthError('downgrade-refused', 'the recipient published a hybrid entry that is not usable; refusing to fall back to schemeId 1');
  }

  return null;
}

/** Scanners keyed by `schemeId`: every suite the recipient ever registered, retired ones included. */
export type ScannerSet = ReadonlyMap<number, Scanner>;

/**
 * Build a scanner set. Throws on two scanners for one `schemeId`. There is deliberately no way to
 * drop a suite on retirement: clearing an ERC-6538 entry stops fresh senders only, and a payment
 * made from a cached meta-address after the clear must still be found.
 */
export function createScannerSet(scanners: readonly Scanner[]): ScannerSet {
  const set = new Map<number, Scanner>();

  for (const scanner of scanners) {
    const schemeId = (scanner.suite ?? SCHEME_3).schemeId;

    if (set.has(schemeId)) {
      throw new StealthError('invalid-suite', `two scanners for schemeId ${schemeId}`);
    }

    set.set(schemeId, scanner);
  }

  return set;
}

/** One announcement that matched a stealth address: its metadata and, when known, the caller. */
export type ObservedAnnouncement = { metadata: Uint8Array; caller?: Hex };

export type LogMatch = {
  /** The `schemeId` the announcement carried, which picked the scanner. */
  schemeId: number;
  match: Match;
  /**
   * The `metadata` of the FIRST announcement seen for this address: view tag, then optional
   * ERC-5564 token metadata. It is unauthenticated, so it is not proof of an amount or a token.
   */
  metadata: Uint8Array;
  /**
   * Every distinct (metadata, caller) pair seen for this address in log order, the first one
   * included. Anyone can copy a pending announcement, keep the epk, address and view tag, and land
   * first with other metadata (ERC-8441 section 3: metadata is unauthenticated).
   */
  announcements: ObservedAnnouncement[];
  /** True when more than one distinct metadata was seen for this address. Show no amount from metadata then. */
  metadataConflict: boolean;
};

function callerOf(caller: string | Uint8Array | undefined): Hex | undefined {
  if (caller === undefined) {
    return undefined;
  }

  const bytes = addressBytes(caller);

  return bytes === null ? undefined : checksumAddress(bytes);
}

/**
 * Scan announcements (for example from `decodeAnnouncementLog`) with a scanner set. Each
 * announcement is processed only under the scanner for the `schemeId` it carries (section 2.3).
 * Announcements without a `schemeId`, or with one the set does not hold, are skipped. Matches come
 * back in log order, deduplicated per `schemeId` and stealth address. A repeat of an address is not
 * dropped silently: its metadata and caller are added to `announcements` and `metadataConflict`
 * says whether they differ. `metadata` stays the first one seen. Whatever the metadata says, take
 * the real amount and token from the chain (the transfer, the balance), never from this field.
 *
 * Filter logs by the Announcer contract address before this (see `decodeAnnouncementLog`'s
 * `announcer` option): a scan cannot tell whose contract emitted the log.
 */
export function scanLog(set: ScannerSet, announcements: Iterable<AnnouncementFields>): LogMatch[] {
  // Per (scheme, chainId when present, address): the entry, its first metadata as hex, and the (metadata, caller) pairs already listed.
  const seen = new Map<string, { entry: LogMatch; first: string; pairs: Set<string> }>();
  const out: LogMatch[] = [];

  for (const announcement of announcements) {
    const normalized = normalizeSchemeId(announcement.schemeId);

    if (normalized === null || normalized > BigInt(Number.MAX_SAFE_INTEGER)) {
      continue;
    }

    const id = Number(normalized);
    const scanner = set.get(id);
    const match = scanner === undefined ? null : scanAnnouncement(scanner, announcement);

    if (match === null) {
      continue;
    }

    const caller = callerOf(announcement.caller);
    // Not .slice(): on a Node Buffer that is a view of the caller's memory, not a copy.
    const metadata = Uint8Array.from(announcement.metadata);
    const observed: ObservedAnnouncement = caller === undefined ? { metadata } : { metadata, caller };
    // Per chain when the announcement carries a chainId (section 2.5): the same address on two chains is two payments.
    const key = match.chainId === undefined ? `${id}:${match.stealthAddress}` : `${id}:${match.chainId}:${match.stealthAddress}`;
    const metadataHex = toHex(metadata);
    const pair = `${metadataHex}:${caller ?? ''}`;
    const known = seen.get(key);

    if (known === undefined) {
      const entry: LogMatch = { schemeId: id, match, metadata: Uint8Array.from(metadata), announcements: [observed], metadataConflict: false };

      seen.set(key, { entry, first: metadataHex, pairs: new Set([pair]) });
      out.push(entry);
    } else if (!known.pairs.has(pair)) {
      known.pairs.add(pair);
      known.entry.announcements.push(observed);
      known.entry.metadataConflict ||= metadataHex !== known.first;
    }
  }

  return out;
}

/** Announcements a reader fetched for one `schemeId`, up to and including block `toBlock`. */
export type SchemeBatch = { toBlock: bigint; announcements: Iterable<AnnouncementFields> };

/** Fetch announcements for `schemeId` from block `fromBlock` (inclusive). May throw or reject. */
export type SchemeReader = (schemeId: number, fromBlock: bigint) => SchemeBatch | Promise<SchemeBatch>;

export type CursorScanResult = {
  matches: LogMatch[];
  /** Next block to read per `schemeId`. Unchanged for every scheme that failed. */
  cursors: Map<number, bigint>;
  /** The failure per `schemeId` that did not advance. */
  errors: Map<number, unknown>;
};

/**
 * The highest block a reader should ask for: `head - confirmations`, never below 0. Pass this as
 * `toBlock`'s ceiling in a {@link SchemeReader}. `scanWithCursors` moves a cursor to
 * `toBlock + 1` whatever the reader returns, so a reader that goes up to the chain head can see
 * an announcement land in a replacement block below the cursor after a reorg, and that
 * announcement is then never scanned. Stop at a confirmed depth (finalized, or a number of blocks
 * that fits the chain's reorg risk).
 */
export function confirmedHead(head: bigint, confirmations: bigint): bigint {
  if (confirmations < 0n) {
    throw new StealthError('invalid-length', 'confirmations cannot be negative');
  }

  return head > confirmations ? head - confirmations : 0n;
}

/**
 * Scan every suite in the set from its own cursor (pattern from z0r0z/tacit PR 263). Each scheme is
 * read and scanned independently: a failed read or a throwing scanner for one `schemeId` keeps
 * that scheme's cursor where it was and is reported in `errors`, while every other scheme
 * advances to `toBlock + 1`. A scheme only advances after its whole batch scanned cleanly, so a
 * retry never skips announcements. Schemes missing from `cursors` start at `startBlock`.
 *
 * The cursor moves to `toBlock + 1` whatever the reader returns. The reader should stop at a
 * confirmed depth (see {@link confirmedHead}): after a reorg, an announcement in a replacement
 * block below the cursor is never scanned.
 */
export async function scanWithCursors(
  set: ScannerSet,
  cursors: ReadonlyMap<number, bigint>,
  read: SchemeReader,
  startBlock = 0n,
): Promise<CursorScanResult> {
  const matches: LogMatch[] = [];
  const next = new Map(cursors);
  const errors = new Map<number, unknown>();

  for (const [schemeId, scanner] of set) {
    const from = cursors.get(schemeId) ?? startBlock;

    try {
      const batch = await read(schemeId, from);

      if (batch.toBlock < from - 1n) {
        throw new StealthError('invalid-length', `reader for schemeId ${schemeId} returned toBlock below the cursor`);
      }

      const found = scanLog(new Map([[schemeId, scanner]]), batch.announcements);

      matches.push(...found);
      next.set(schemeId, batch.toBlock + 1n);
    } catch (error) {
      errors.set(schemeId, error);

      if (cursors.has(schemeId)) {
        next.set(schemeId, from);
      } else {
        next.delete(schemeId);
      }
    }
  }

  return { matches, cursors: next, errors };
}
