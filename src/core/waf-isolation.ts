/**
 * WAF hard-block contingency (aligned with upstream account-isolation.ts).
 *
 * When a Baxia/TMD challenge could NOT be solved, quarantining the account is
 * not enough: the fingerprint seed is derived from the accountId, so the
 * account returns from cooldown on the SAME device identity the WAF already
 * flagged, and the challenge re-propagates immediately. The contingency here:
 *  - escalates the quarantine window per consecutive hard block (×2, capped),
 *  - rotates the account's fingerprint seed (fresh device identity),
 *  - closes the account's Playwright context so the next use re-initializes
 *    with the rotated profile (cookies/storage persist in the profile dir).
 *
 * Per-account quarantine remains isolated. The separate global circuit only
 * pauses admission of new streams after a burst across distinct accounts.
 */
import { config } from "./config.ts";
import { logger } from "./logger.ts";
import { markAccountRateLimited } from "./account-manager.ts";
import { rotateFingerprintSeed } from "../services/fingerprint.ts";

const ESCALATION_FACTOR = 2;
const MAX_CONSECUTIVE_FOR_ESCALATION = 4;

interface WafBlockState {
  consecutiveHardBlocks: number;
  lastBlockAt: number;
}

const states = new Map<string, WafBlockState>();

// A burst of hard WAF blocks across DISTINCT accounts indicates an
// upstream-wide challenge wave. Stop admitting NEW streams briefly; existing
// streams are deliberately untouched.
const GLOBAL_WAF_WINDOW_MS = 60_000;
const GLOBAL_WAF_THRESHOLD = 3;
const GLOBAL_WAF_COOLDOWN_MS = 30_000;
let globalWafBlocks: Array<{ accountId: string; timestamp: number }> = [];
let globalWafOpenUntil = 0;

export interface GlobalWafCircuitState {
  open: boolean;
  failuresInWindow: number;
  retryAfterMs: number;
  openUntil: number | null;
}

export function getGlobalWafCircuitState(now = Date.now()): GlobalWafCircuitState {
  if (globalWafOpenUntil > 0 && globalWafOpenUntil <= now) {
    globalWafOpenUntil = 0;
    globalWafBlocks = [];
  }
  globalWafBlocks = globalWafBlocks.filter(
    (block) => now - block.timestamp < GLOBAL_WAF_WINDOW_MS,
  );
  const blockedAccounts = new Set(globalWafBlocks.map((block) => block.accountId));
  const open = globalWafOpenUntil > now;
  return {
    open,
    failuresInWindow: blockedAccounts.size,
    retryAfterMs: open ? globalWafOpenUntil - now : 0,
    openUntil: open ? globalWafOpenUntil : null,
  };
}

function recordGlobalWafBlock(accountId: string, now: number): void {
  if (globalWafOpenUntil > 0 && globalWafOpenUntil <= now) {
    globalWafOpenUntil = 0;
    globalWafBlocks = [];
  }
  globalWafBlocks = globalWafBlocks.filter(
    (block) => now - block.timestamp < GLOBAL_WAF_WINDOW_MS,
  );
  const existingBlock = globalWafBlocks.find(
    (block) => block.accountId === accountId,
  );
  if (existingBlock) {
    existingBlock.timestamp = now;
  } else {
    globalWafBlocks.push({ accountId, timestamp: now });
  }
  const blockedAccounts = new Set(globalWafBlocks.map((block) => block.accountId));
  if (blockedAccounts.size >= GLOBAL_WAF_THRESHOLD) {
    globalWafOpenUntil = Math.max(globalWafOpenUntil, now + GLOBAL_WAF_COOLDOWN_MS);
    logger.error(
      `[WafIsolation] Global WAF circuit opened after hard blocks on ${blockedAccounts.size} accounts in ${Math.round(GLOBAL_WAF_WINDOW_MS / 1000)}s; new streams paused for ${Math.round(GLOBAL_WAF_COOLDOWN_MS / 1000)}s`,
    );
  }
}

/** Test/admin helper. Does not affect active streams or per-account quarantine. */
export function resetGlobalWafCircuit(): void {
  globalWafBlocks = [];
  globalWafOpenUntil = 0;
}

export interface WafBlockResult {
  cooldownMs: number;
  fingerprintRotated: true;
  escalated: boolean;
}

type ContextResetListener = (accountId: string) => void | Promise<void>;
let contextResetListener: ContextResetListener | null = null;

/**
 * Register the hook that physically resets an account's browser context after
 * a fingerprint rotation. Injected by the Playwright layer so this module
 * stays decoupled from it (and unit-testable without a browser).
 */
export function setWafContextResetListener(fn: ContextResetListener | null): void {
  contextResetListener = fn;
}

function getState(accountId: string): WafBlockState {
  let state = states.get(accountId);
  if (!state) {
    state = { consecutiveHardBlocks: 0, lastBlockAt: 0 };
    states.set(accountId, state);
  }
  return state;
}

export function getWafHardBlockCount(accountId: string): number {
  return states.get(accountId)?.consecutiveHardBlocks ?? 0;
}

/**
 * Record an unsolvable WAF challenge on `accountId`: quarantine (escalating),
 * rotate the device fingerprint, and reset the browser context.
 */
export function recordWafHardBlock(accountId: string): WafBlockResult {
  const state = getState(accountId);
  state.consecutiveHardBlocks += 1;
  state.lastBlockAt = Date.now();
  recordGlobalWafBlock(accountId, state.lastBlockAt);

  const base = config.captcha.accountCooldownMs;
  const cap = config.captcha.hardBlockMaxCooldownMs;
  const exponent = Math.min(
    state.consecutiveHardBlocks - 1,
    MAX_CONSECUTIVE_FOR_ESCALATION,
  );
  const cooldownMs = Math.min(cap, base * Math.pow(ESCALATION_FACTOR, exponent));

  if (cooldownMs > 0) {
    markAccountRateLimited(accountId, cooldownMs, "WafChallenge");
  }

  rotateFingerprintSeed(accountId);
  logger.warn(
    `[WafIsolation] Hard WAF block on ${accountId}: fingerprint rotated (streak ${state.consecutiveHardBlocks}), quarantined ${Math.round(cooldownMs / 1000)}s`,
  );

  if (contextResetListener) {
    // Best-effort: the next use re-initializes the context with the rotated
    // profile; a failed close must not abort the quarantine.
    void Promise.resolve(contextResetListener(accountId)).catch((error: unknown) => {
      logger.warn(
        `[WafIsolation] Context reset listener failed for ${accountId}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    });
  }

  return {
    cooldownMs,
    fingerprintRotated: true,
    escalated: state.consecutiveHardBlocks > 1,
  };
}

/** A successful stream on the account clears the escalation streak. */
export function noteWafRecovery(accountId: string): void {
  const state = states.get(accountId);
  if (state && state.consecutiveHardBlocks > 0) {
    state.consecutiveHardBlocks = 0;
  }
}

/** Test/admin helper: drop all isolation state for an account. */
export function clearWafIsolation(accountId: string): void {
  states.delete(accountId);
}
