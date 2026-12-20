import { StealthError } from './errors.ts';

/** Standard ERC-1271 `isValidSignature(bytes32,bytes)` magic return value. */
export const ERC1271_MAGIC_VALUE: `0x${string}` = '0x1626ba7e';

/** Standard ERC-7913 `verify(bytes,bytes32,bytes)` magic return value. */
export const ERC7913_MAGIC_VALUE: `0x${string}` = '0x024ad318';

/**
 * Expected return-value convention of an underlying signature or proof verifier
 * wrapped by `createStrictVerifierAdapter`.
 */
export type StrictVerifierMode = 'boolean' | 'erc1271' | 'erc7913' | 'revert-only';

/** Raw result returned by a verifier call before strict fail-closed enforcement. */
export type RawVerifierResult =
  | { reverted: true; reason?: string }
  | { reverted: false; returnData: boolean | `0x${string}` | Uint8Array | null | undefined };

/** Verified outcome returned by `createStrictVerifierAdapter` only when strictly valid. */
export type StrictVerifierOutcome = {
  valid: true;
  mode: StrictVerifierMode;
  matchedReturn: boolean | `0x${string}` | 'empty';
};

function normalizeHexReturn(value: `0x${string}` | Uint8Array): `0x${string}` {
  if (typeof value === 'string') {
    const trimmed = value.toLowerCase();
    if (!/^0x[0-9a-f]*$/.test(trimmed) || trimmed.length % 2 !== 0) {
      throw new StealthError('invalid-abi', `malformed hex return data: ${value}`);
    }
    return trimmed as `0x${string}`;
  }
  let hex = '0x';
  for (let i = 0; i < value.length; i++) {
    hex += value[i]!.toString(16).padStart(2, '0');
  }
  return hex as `0x${string}`;
}

function extractLeadingBytes4(hex: `0x${string}`): `0x${string}` | null {
  // Accept exact 4-byte return (0x + 8 hex chars) or ABI-encoded bytes4 in 32-byte word (0x + 64 hex chars with 28 trailing zero bytes).
  if (hex.length === 10) return hex;
  if (hex.length === 66 && hex.slice(10) === '0'.repeat(56)) {
    return hex.slice(0, 10) as `0x${string}`;
  }
  return null;
}

/**
 * Wraps a 7702, 7851, or 8141 verifier call and forces a throw/revert on every invalid or ambiguous
 * outcome. Explicitly catches verifiers that silently return `false`, `0x00000000`, wrong `bytes4`
 * magic values, empty return data where a magic value is required, or malformed words.
 */
export function createStrictVerifierAdapter<TInput>(
  rawVerifier: (input: TInput) => RawVerifierResult,
  mode: StrictVerifierMode,
): (input: TInput) => StrictVerifierOutcome {
  return (input: TInput): StrictVerifierOutcome => {
    const res = rawVerifier(input);
    if (res.reverted) {
      throw new StealthError('invalid-abi', `strict verifier reverted: ${res.reason ?? 'execution reverted'}`);
    }

    const ret = res.returnData;

    if (mode === 'boolean') {
      if (ret === true) {
        return { valid: true, mode, matchedReturn: true };
      }
      if (ret === false) {
        throw new StealthError('invalid-abi', 'strict verifier rejected: underlying verifier returned false instead of reverting');
      }
      if (typeof ret === 'string' || ret instanceof Uint8Array) {
        const hex = normalizeHexReturn(ret);
        if (hex === `0x${'00'.repeat(31)}01`) {
          return { valid: true, mode, matchedReturn: true };
        }
        throw new StealthError('invalid-abi', `strict verifier rejected non-true boolean return data: ${hex}`);
      }
      throw new StealthError('invalid-abi', 'strict verifier rejected empty or non-boolean return value');
    }

    if (mode === 'erc1271' || mode === 'erc7913') {
      const expected = mode === 'erc1271' ? ERC1271_MAGIC_VALUE : ERC7913_MAGIC_VALUE;
      if (typeof ret !== 'string' && !(ret instanceof Uint8Array)) {
        throw new StealthError('invalid-abi', `strict ${mode} verifier rejected non-bytes return value`);
      }
      const hex = normalizeHexReturn(ret);
      if (hex === '0x') {
        throw new StealthError('invalid-abi', `strict ${mode} verifier rejected empty return data`);
      }
      const magic = extractLeadingBytes4(hex);
      if (magic !== expected) {
        throw new StealthError(
          'invalid-abi',
          `strict ${mode} verifier rejected wrong bytes4 magic: expected ${expected}, got ${magic ?? hex}`,
        );
      }
      return { valid: true, mode, matchedReturn: expected };
    }

    // revert-only mode (EIP-8141 PROOF frame): must not return boolean false or zero magic
    if (ret === false) {
      throw new StealthError('invalid-abi', 'strict revert-only verifier rejected boolean false return');
    }
    if (typeof ret === 'string' || ret instanceof Uint8Array) {
      const hex = normalizeHexReturn(ret);
      if (hex === '0x') {
        return { valid: true, mode, matchedReturn: 'empty' };
      }
      throw new StealthError(
        'invalid-abi',
        `strict revert-only verifier rejected non-empty return data (${hex}); wrap ERC-1271/ERC-7913/bool verifiers explicitly`,
      );
    }
    if (ret === undefined || ret === null) {
      return { valid: true, mode, matchedReturn: 'empty' };
    }
    throw new StealthError('invalid-abi', 'strict revert-only verifier rejected unexpected non-empty return value');
  };
}

/** Result of comparing load-balanced RPC submission acceptance against canonical block inclusion. */
export type RpcInclusionCheckResult = {
  txHash: `0x${string}`;
  acceptedByRpc: boolean;
  acceptedByLocalClient: boolean;
  includedInBlock: boolean;
  mismatch: boolean;
  reason?: string;
};

/**
 * Harness that detects the interface hazard where a load-balanced RPC endpoint returns a tx hash
 * while the local client or canonical block builder rejects or evicts the transaction (for example
 * EIP-7851 `0xef0101` ECDSA eviction or EIP-8141 `TXPARAM` halts).
 */
export async function checkRpcVsBlockInclusion(params: {
  rawTx: `0x${string}`;
  sendViaRpc: (rawTx: `0x${string}`) => Promise<{ accepted: true; txHash: `0x${string}` } | { accepted: false; error: string }>;
  validateLocally: (rawTx: `0x${string}`) => Promise<{ accepted: boolean; reason?: string }>;
  checkBlockInclusion: (txHash: `0x${string}`) => Promise<{ included: boolean; reason?: string }>;
}): Promise<RpcInclusionCheckResult> {
  const [rpcRes, localRes] = await Promise.all([
    params.sendViaRpc(params.rawTx),
    params.validateLocally(params.rawTx),
  ]);

  if (!rpcRes.accepted) {
    return {
      txHash: '0x0000000000000000000000000000000000000000000000000000000000000000',
      acceptedByRpc: false,
      acceptedByLocalClient: localRes.accepted,
      includedInBlock: false,
      mismatch: localRes.accepted,
      reason: rpcRes.error,
    };
  }

  const blockRes = await params.checkBlockInclusion(rpcRes.txHash);
  const mismatch = !localRes.accepted || !blockRes.included;
  return {
    txHash: rpcRes.txHash,
    acceptedByRpc: true,
    acceptedByLocalClient: localRes.accepted,
    includedInBlock: blockRes.included,
    mismatch,
    reason: mismatch ? (localRes.reason ?? blockRes.reason ?? 'RPC accepted transaction that was not included in block') : undefined,
  };
}

/* ------------------------------------------------------------------ EIP-8141 TXPARAM 0x08 / 0x10 negative checks
 *
 * EIP-8141 master (after ethereum/EIPs PR 12958 and PR 12967) leaves TXPARAM selectors 0x08 and 0x10
 * undefined and halting. Meanwhile ethereum/execution-specs PR 4209 (commit 23830a19) still returns the
 * signature hash at TXPARAM(0x08) and reads 0x10.
 */

/** EIP-8141 TXPARAM selector profile under test. */
export type TxParamSpecProfile = 'eip8141-master' | 'exec-specs-pr4209';

/** Result of evaluating an EIP-8141 `TXPARAM` selector against a spec profile. */
export type TxParamEvalResult =
  | { defined: true; halted: false; selector: number; name: string }
  | { defined: false; halted: true; selector: number; reason: string };

/**
 * Defined `TXPARAM` selectors on EIP-8141 master (after EIPs PR 12958 and PR 12967).
 * Note: `0x08` and `0x10` are intentionally absent (undefined and halting on master).
 */
export const EIP8141_MASTER_TXPARAM_SELECTORS: Readonly<Record<number, string>> = Object.freeze({
  0x00: 'tx_type',
  0x01: 'nonce',
  0x02: 'sender',
  0x03: 'max_priority_fee_per_gas',
  0x04: 'max_fee_per_gas',
  0x05: 'max_fee_per_blob_gas',
  0x06: 'max_cost',
  0x07: 'blob_count',
  0x09: 'frame_count',
  0x0a: 'current_frame_index',
  0x0b: 'payer',
  0x0c: 'sender_approved',
  0x0d: 'payer_approved',
  0x0e: 'nonce_key_count',
  0x0f: 'sig_hash_length',
});

/** Extra selectors still exposed in execution-specs PR 4209 (commit 23830a19) that halt on EIP-8141 master. */
export const EXEC_SPECS_PR4209_EXTRA_TXPARAM_SELECTORS: Readonly<Record<number, string>> = Object.freeze({
  0x08: 'sig_hash_legacy_32',
  0x10: 'sig_hash_40_shake256',
});

/**
 * Evaluates a `TXPARAM(selector)` opcode lookup under either `eip8141-master` or `exec-specs-pr4209`.
 * On `eip8141-master`, selectors `0x08` and `0x10` MUST halt as undefined.
 */
export function evaluateTxParamSelector(
  selector: number,
  profile: TxParamSpecProfile = 'eip8141-master',
): TxParamEvalResult {
  if (!Number.isInteger(selector) || selector < 0 || selector > 0xff) {
    return { defined: false, halted: true, selector, reason: `TXPARAM selector out of uint8 range: ${String(selector)}` };
  }
  const masterName = EIP8141_MASTER_TXPARAM_SELECTORS[selector];
  if (masterName !== undefined) {
    return { defined: true, halted: false, selector, name: masterName };
  }
  if (profile === 'exec-specs-pr4209') {
    const extraName = EXEC_SPECS_PR4209_EXTRA_TXPARAM_SELECTORS[selector];
    if (extraName !== undefined) {
      return { defined: true, halted: false, selector, name: extraName };
    }
  }
  return {
    defined: false,
    halted: true,
    selector,
    reason: `TXPARAM(0x${selector.toString(16).padStart(2, '0')}) is undefined and halts under ${profile}`,
  };
}

/**
 * Compares `TXPARAM(selector)` behavior between EIP-8141 master and execution-specs PR 4209.
 * Flags `diverges: true` for `0x08` and `0x10`.
 */
export function detectTxParamSelectorMismatch(selector: number): {
  selector: number;
  master: TxParamEvalResult;
  execSpecsPr4209: TxParamEvalResult;
  diverges: boolean;
} {
  const master = evaluateTxParamSelector(selector, 'eip8141-master');
  const execSpecsPr4209 = evaluateTxParamSelector(selector, 'exec-specs-pr4209');
  return {
    selector,
    master,
    execSpecsPr4209,
    diverges: master.defined !== execSpecsPr4209.defined || master.halted !== execSpecsPr4209.halted,
  };
}
