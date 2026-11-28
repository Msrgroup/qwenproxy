/**
 * An explicit upstream WAF/CAPTCHA denial is handled fail-closed:
 * - escalate the affected account's quarantine window (×2, capped),
 * - track distinct-account blocks and pause new admissions during a burst.
 *
 * This module does not rotate browser fingerprints, reset browser identity,
 * solve challenges, or move the request to another account.
 */
import { config } from "./config.ts";
import { logger } from "./logger.ts";
import { markAccountRateLimited } from "./account-manager.ts";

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
  fingerprintRotated: false;
  escalated: boolean;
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
 * Record an upstream WAF access denial on `accountId`: quarantine (escalating)
 * and update the global circuit. Browser identity is deliberately untouched.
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

  logger.warn(
    `[WafIsolation] Upstream WAF denial on ${accountId}: quarantined ${Math.round(cooldownMs / 1000)}s (streak ${state.consecutiveHardBlocks}); browser identity unchanged`,
  );

  return {
    cooldownMs,
    fingerprintRotated: false,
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
