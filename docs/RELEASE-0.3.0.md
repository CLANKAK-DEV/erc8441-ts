# Release notes draft: 0.3.0

Status: draft. `package.json` still says 0.2.0, nothing is tagged and nothing is published. Written against `main` at `a3e7f73` (16 December 2026) and compared with the published npm package 0.2.0. The full list of changes is in `CHANGELOG.md`.

Why 0.3.0 and not 0.2.1: some calls that returned a value in 0.2.0 now throw.

## Upgrading from 0.2.0

No export was removed. 121 were added. The 30 exported constants of 0.2.0 have the same values.

Stored keys and backups keep working. `deriveKeys`, `deriveBackup` and `generateStealthAddress` with fixed randomness gave the same output in both versions for a fixed input. A 24-word backup made with 0.2.0 restores the same stealth keys and the same recovery entry.

### 1. `selectSuite` throws for a broken hybrid entry

In 0.2.0 a schemeId 3 registry entry that does not decode gave `null`, the same answer as "not registered". A wallet could not tell the two apart.

| Registry entries | 0.2.0 | 0.3.0 |
| --- | --- | --- |
| nothing, or an empty (cleared) entry | `null` | `null` |
| schemeId 1 only | `null` | `null`, or the schemeId 1 entry with `allowClassicalFallback: true` |
| broken schemeId 3, nothing else | `null` | throws `invalid-meta-address` |
| broken schemeId 3 and a valid schemeId 1 | `null` | throws `downgrade-refused`, or gives the schemeId 1 entry with `allowClassicalFallback: true` |

Before:

```ts
const choice = selectSuite(entries);

if (choice === null) {
  show('This recipient has no stealth address');
}
```

After:

```ts
try {
  const choice = selectSuite(entries);

  if (choice === null) {
    show('This recipient has no usable hybrid stealth address');
  }
} catch (error) {
  if (error instanceof StealthError && (error.code === 'invalid-meta-address' || error.code === 'downgrade-refused')) {
    show('This recipient published a hybrid entry that is broken. Ask them to register it again');
  } else {
    throw error;
  }
}
```

### 2. `encodeAnnounce` refuses announcements no scanner can find

0.2.0 encoded them, so a sender could pay an address the recipient never detects.

| Input | 0.2.0 | 0.3.0 |
| --- | --- | --- |
| schemeId 3 with an `ephemeralPubKey` that is not 1121 bytes | calldata | throws `invalid-length` |
| schemeId 3 whose first 33 bytes are not a compressed point | calldata | throws `invalid-point` |
| empty `metadata` (no view tag) | calldata | throws `invalid-length` |
| negative or fractional `schemeId` | throws `invalid-hex` or a `RangeError` | throws `invalid-suite` |

Prefer the new `encodeAnnounceFor(payment, tokenMetadata?, schemeId?)`. It takes the result of `generateStealthAddress`, so the address, `epk || ct` and view tag cannot be mixed up. It throws `invalid-suite` when `schemeId` is not the one the address was made under.

### 3. Smaller changes in behaviour

- `scanAnnouncement`, `scanLog` and `scanWithCursors` skip an announcement whose `schemeId` is NaN, Infinity or a fraction. 0.2.0 threw a `RangeError`, so one bad record stopped a scan.
- `deriveStealthKey` returns `null` when the key would be zero. 0.2.0 returned 32 zero bytes.
- `scanLog` copies `metadata` passed as a Node `Buffer`. In 0.2.0 the result shared the caller's memory.
- `encodeAnnounceFor`, `nativeTransferMetadata` and `erc20TransferMetadata` throw `invalid-length` when the view tag is not an integer from 0 to 255. 0.2.0 wrapped 256 to 0 through `Uint8Array.of`.
- `deriveKeygenSeed` and `deriveKeys` throw `invalid-length` for a keygen index that is not a non-negative safe integer, and `deriveKeygenSeed` throws `invalid-suite` for a bad `schemeId`. 0.2.0 threw `invalid-hex` or a `RangeError`.
- `encodeRegisterKeys` and `encodeStealthMetaAddressOf` throw `invalid-suite` for a `schemeId` that is not a non-negative safe integer.

### 4. Types

- `LogMatch` has two new required fields, `announcements` and `metadataConflict`. Code that builds a `LogMatch` by hand, for example in a test mock, has to add them. When `metadataConflict` is true, do not show an amount taken from `metadata`.
- `StealthErrorCode` has four new members: `downgrade-refused`, `unsupported-backup`, `backup-checksum` and `unpinned-verifier`. An exhaustive `switch` needs them.
- New optional fields: `GeneratedStealthAddress.schemeId`, `AnnouncementFields.caller`, `AnnouncementLog.emitter`.

### 5. Dependencies

`@noble/post-quantum` is pinned to exactly 0.8.0 (it was `^0.5.4`). `@noble/curves` and `@noble/hashes` move to `^2.5.0`. The supported Node versions are unchanged.

## If you used `main` between releases

Version 0.2.0 has no ERC-8499 code and no EIP-8141 code. This section is only for code that was built against a commit of `main` after 0.2.0.

### ERC-8499 sub-roots (PR 25), breaking

ERC-8499 was merged with sub-roots. Every seed, application secret and fingerprint now comes from a sub-root and never from the root directly, so for the same phrase all of them differ from what earlier commits gave. The vectors are regenerated in `tests/vectors/erc8499-merged.json`. The old set stays in `tests/vectors/erc8499.json` to show the break.

`backupSeedFromPhrase` is affected. For the phrase `abandon` x23 `art` with an empty passphrase:

| Function | Result starts with |
| --- | --- |
| `backupSeedFromPhrase`, also named `backupSeedFromPhraseSubRoot` | `0x0e96084b` |
| `backupSeedFromPhraseLegacy`, what `backupSeedFromPhrase` gave before PR 25 | `0x0ae173a0` |

If you registered a recovery key derived from a phrase with an earlier commit, restore it with `backupSeedFromPhraseLegacy`. The sub-root label `erc-8543/registry` is provisional until ERC-8543 names it. Details: `docs/ERC-8499-SUBROOTS.md`.

### EIP-8141 frames use 160-bit sets by default (PR 23), breaking

`pqClaimKey`, `buildPqFrameProof`, `parsePqFrameProof` and `encodePqVerifierInput` throw `invalid-suite` for `ml-dsa-44` and the 144-bit `leansphincs` set unless called with `{ allowBelow160: true }`.

### 40-byte leanSPHINCS profile (PR 26), off by default

`leanSphincs160Message({ msg })` still gives the 32-byte message and 8 zero bytes (`LEANSPHINCS40_DEFAULT_PROFILE` is `pad8`). `leanSphincs160Message({ profile: 'sighash40', sigHash40 })` opts in to a 40-byte digest from `keccak40` and refuses a 32-byte one. It follows EIPs PRs 12930, 12931 and 12932, which were open when this was written, so it can still change.

## New exports

All names are exported from the package entry point, `src/index.ts`.

| Area | Values | Types |
| --- | --- | --- |
| Scheme choice and scanning | `CLASSICAL_SCHEME_ID`, `normalizeSchemeId`, `confirmedHead`, `scanWithCursors` | `ClassicalChoice`, `SelectOptions`, `ObservedAnnouncement`, `SchemeBatch`, `SchemeReader`, `CursorScanResult` |
| Sender | `encodeAnnounceFor` | |
| Receiver handle | `createReceiver` | `Receiver`, `ReceiverKeys` |
| ERC-8543 recovery entry | `ERC8543_REGISTRY`, `ERC8543_CODE_HASH`, `ERC8543_E_LABEL`, `ERC8543_E_SUB_ROOT_LABEL`, `backupSeedFromPhrase`, `backupSeedFromPhraseSubRoot`, `backupSeedFromPhraseLegacy`, `encodeEntryOf`, `decodeEntryOf`, `entryStorageSlot`, `decodeEntryStorage`, `checkRecoveryEntry` | `RecoveryEntry`, `RecoveryEntryCheck` |
| Backup check record | `BACKUP_CHECK_LABEL`, `BACKUP_CHECK_SCHEME_ID`, `BACKUP_CHECK_TAG`, `BACKUP_CHECK_VERSION`, `createBackupCheck`, `verifyBackupCheck`, `backupCheckChecksum`, `encodeBackupCheckText`, `parseBackupCheckText`, `assertMetaAddressMatchesBackup` | `BackupCheck` |
| ERC-8499 | `ERC8499_SALT`, `ERC8499_EVM_CHAIN_LABEL`, `ERC8499_PURPOSE_SUB_ROOT`, `ERC8499_PURPOSE_FINGERPRINT`, `ERC8499_PURPOSE_APP_SECRET`, `ERC8499_PURPOSE_STATEFUL`, `ERC8499_PURPOSE_STATELESS`, `normalizePhrase`, `erc8499Root`, `erc8499RandomRoot`, `erc8499SubRoot`, `erc8499SubRootInfo`, `erc8499ChainSubRoot`, `isErc8499ChainLabel`, `erc8499Info`, `erc8499Fingerprint`, `erc8499StatelessSeed`, `erc8499StatefulSeed`, `erc8499AppSecret` | |
| EIP-8141 frames, experimental | `PQ_FRAME_SCHEMES`, `DEFAULT_PQ_FRAME_SCHEME`, `pqClaimKey`, `buildPqFrameProof`, `parsePqFrameProof`, `encodePqVerifierInput`, `keccak40`, `encodeProofClaim`, `proofClaimLength`, `resolveProofClaim` | `PqFrameScheme`, `PqFrameOptions`, `PqFrameProof` |
| ML-DSA, experimental | `MLDSA44_VERIFIER`, `MLDSA44_INPUT_LENGTH`, `MLDSA44_PK_LENGTH`, `MLDSA44_PROOF_LENGTH`, `MLDSA44_SIG_LENGTH`, `buildMldsa44FrameProof`, `parseMldsa44FrameProof`, `encodeMldsa44VerifierInput`, `mldsa44VerifierModel`, `signMldsa44Frame`, `MLDSA65_PK_LENGTH`, `MLDSA65_SIG_LENGTH`, `mldsa65VerifierModel`, `signMldsa65Frame` | `Mldsa44FrameProof` |
| leanSPHINCS, experimental | `LEANSPHINCS_VERIFIER`, `LEANSPHINCS_INPUT_LENGTH`, `LEANSPHINCS_PK_LENGTH`, `LEANSPHINCS_PROOF_LENGTH`, `LEANSPHINCS_SIG_LENGTH`, `LEANSPHINCS160_CONTEXT`, `LEANSPHINCS160_MSG_LENGTH`, `LEANSPHINCS160_PK_LENGTH`, `LEANSPHINCS160_SIG_LENGTH`, `LEANSPHINCS40_DEFAULT_PROFILE`, `buildLeanSphincsFrameProof`, `leanSphincsSignedMessage`, `leanSphincs160Message` | `LeanSphincsScheme`, `LeanSphincs40Profile` |
| Verifier pinning | `EMPTY_CODE_HASH`, `PQ_PARAM_SET_IDS`, `assertVerifierPinned`, `parseVerifierWord` | `PinnedVerifier`, `VerifierPin`, `VerifierIo`, `VerifierKat` |
| Gas estimates | `TX_INTRINSIC_GAS`, `EIP7976_GAS_PER_CALLDATA_BYTE`, `eip7976SignatureFloorGas`, `LEANSPHINCS_GAS_SOURCE`, `LEANSPHINCS_F_SIGNATURE_BYTES`, `LEANSPHINCS_F_CALLDATA_FLOOR_GAS`, `LEANSPHINCS_LAYERED_SIGNATURE_BYTES`, `LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS`, `MEASURED_GLAMSTERDAM`, `MEASURED_PRAGUE`, `paymentTotal`, `cycleTotal` | |

`ERC8810_REGISTRY` and `ERC8810_CODE_HASH` still work and are deprecated. Use `ERC8543_REGISTRY` and `ERC8543_CODE_HASH`.

## Release checklist

Steps marked OWNER ONLY are for Sirius. No script or agent runs them.

1. Check that the list of exports above still matches `src/index.ts`, if anything was merged after `a3e7f73`.
2. Install and run every check:

   ```shell
   npm ci
   npm run typecheck && npm run lint && npm test && npm run conformance
   ```

3. Version bump check (OWNER ONLY to apply). `package.json` and `CITATION.cff` stay at 0.2.0 on this branch. Confirm:

   ```shell
   node -p "require('./package.json').version"
   grep -E '^## ' CHANGELOG.md
   grep '^version:' CITATION.cff
   ```

   The next published version is 0.3.0 because some 0.2.0 calls now throw. OWNER ONLY. In one commit, set the version to 0.3.0 and rename the `Unreleased` heading in `CHANGELOG.md`:

   ```shell
   npm version 0.3.0 --no-git-tag-version
   git diff --stat
   ```

   - `CHANGELOG.md` needs a line that starts with `## 0.3.0`. The release-check workflow fails without it.
   - `version` in `CITATION.cff` is separate and still says 0.2.0.
4. Build from an empty `dist/`. There is no `prepack` script, so `npm pack` and `npm publish` ship whatever is in `dist/`. A folder left from 0.2.0 would add files that no longer exist in `src/`, such as `dist/backup.js`.

   ```shell
   rm -rf dist && npm run build
   npm pack --dry-run
   ```

   Compare with the result on `a3e7f73`: 62 files, 84.3 kB packed, 283.8 kB unpacked. The files are `CHANGELOG.md`, `LICENSE`, `README.md`, `package.json`, and a `.js` and `.d.ts` pair for each of the 29 files in `src/`.
5. OWNER ONLY. Merge, then tag the merge commit and push the tag:

   ```shell
   git tag -a v0.3.0 -m "erc8441-ts 0.3.0"
   git push origin v0.3.0
   ```

6. OWNER ONLY. Publish from that tag, after step 4 was run again on it:

   ```shell
   npm publish
   ```

7. Install the published package in an empty folder and import it.
