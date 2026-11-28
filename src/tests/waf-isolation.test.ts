import { test } from "node:test";
import assert from "node:assert/strict";

process.env.TEST_MOCK_QWEN_AUTH = "true";

import { config } from "../core/config.ts";
import {
  getFingerprintProfile,
  rotateFingerprintSeed,
  clearFingerprintCache,
} from "../services/fingerprint.ts";
import {
  recordWafHardBlock,
  noteWafRecovery,
  getWafHardBlockCount,
  getGlobalWafCircuitState,
  resetGlobalWafCircuit,
} from "../core/waf-isolation.ts";
import {
  getAccountCooldownInfo,
  clearAccountCooldown,
} from "../core/account-manager.ts";
import {
  getStream,
  hasActiveStreamsForAccount,
  registerStream,
  removeStream,
  runWhenAccountStreamsDrained,
  transferStream,
} from "../core/stream-registry.ts";
import { WafChallengeError } from "../services/qwen-errors.ts";
import { classifyRetryAction } from "../routes/chat/retry-policy.ts";

test("rotateFingerprintSeed changes the device identity deterministically", () => {
  clearFingerprintCache();
  const before = getFingerprintProfile("rot-acc");
  rotateFingerprintSeed("rot-acc");
  const after = getFingerprintProfile("rot-acc");

  assert.notEqual(after.seed, before.seed, "seed must change after rotation");
  // Deterministic again after the rotation (stable until the next one).
  assert.deepEqual(
    getFingerprintProfile("rot-acc"),
    after,
    "profile must be stable after rotation",
  );
  clearFingerprintCache();
});

test("hard WAF block rotates the fingerprint and quarantines the account", () => {
  clearFingerprintCache();
  const acc = "waf-hard-1";
  clearAccountCooldown(acc);
  const before = getFingerprintProfile(acc);

  const result = recordWafHardBlock(acc);

  assert.equal(result.fingerprintRotated, true);
  assert.notEqual(
    getFingerprintProfile(acc).seed,
    before.seed,
    "recovery must NOT return on the fingerprint the WAF already flagged",
  );
  const cd = getAccountCooldownInfo(acc);
  assert.ok(cd, "account must be quarantined after a hard block");
  assert.equal(cd!.reason, "WafChallenge");
  clearAccountCooldown(acc);
  clearFingerprintCache();
});

test("consecutive hard blocks escalate the quarantine, capped, and reset on recovery", () => {
  const acc = "waf-hard-2";
  clearAccountCooldown(acc);
  const base = config.captcha.accountCooldownMs;
  const cap = config.captcha.hardBlockMaxCooldownMs;

  const first = recordWafHardBlock(acc);
  assert.equal(first.cooldownMs, base);
  const second = recordWafHardBlock(acc);
  assert.equal(second.cooldownMs, Math.min(cap, base * 2));
  const third = recordWafHardBlock(acc);
  assert.equal(third.cooldownMs, Math.min(cap, base * 4));
  assert.equal(getWafHardBlockCount(acc), 3);

  noteWafRecovery(acc);
  assert.equal(getWafHardBlockCount(acc), 0);
  const afterRecovery = recordWafHardBlock(acc);
  assert.equal(
    afterRecovery.cooldownMs,
    base,
    "counter must reset after a successful stream",
  );

  clearAccountCooldown(acc);
});

test("escalation never exceeds the configured cap", () => {
  const acc = "waf-hard-3";
  clearAccountCooldown(acc);
  let last = 0;
  for (let i = 0; i < 10; i++) {
    last = recordWafHardBlock(acc).cooldownMs;
  }
  assert.ok(
    last <= config.captcha.hardBlockMaxCooldownMs,
    `cooldown ${last} must stay capped`,
  );
  clearAccountCooldown(acc);
});


test("global WAF circuit requires distinct accounts, opens on a burst, then resets", () => {
  resetGlobalWafCircuit();
  clearFingerprintCache();
  const accounts = ["global-waf-1", "global-waf-2", "global-waf-3"];
  for (const accountId of accounts) clearAccountCooldown(accountId);

  recordWafHardBlock(accounts[0]);
  recordWafHardBlock(accounts[0]);
  recordWafHardBlock(accounts[0]);
  assert.equal(getGlobalWafCircuitState().open, false);
  assert.equal(getGlobalWafCircuitState().failuresInWindow, 1);

  recordWafHardBlock(accounts[1]);
  recordWafHardBlock(accounts[2]);
  const open = getGlobalWafCircuitState();
  assert.equal(open.open, true);
  assert.equal(open.failuresInWindow, 3);
  assert.ok(open.retryAfterMs > 0);
  assert.ok(open.openUntil);
  assert.equal(getGlobalWafCircuitState(open.openUntil! + 1).open, false);

  for (const accountId of accounts) clearAccountCooldown(accountId);
  resetGlobalWafCircuit();
  clearFingerprintCache();
});

test("WAF context reset callback waits until every active stream for the account drains", () => {
  const accountId = "waf-stream-preserve";
  const firstKey = "waf-stream-preserve-1";
  const secondKey = "waf-stream-preserve-2";
  const firstController = new AbortController();
  const secondController = new AbortController();
  let resetCalled = false;

  const entry = (abortController: AbortController) => ({
    abortController,
    accountId,
    uiSessionId: "waf-stream-session",
    targetResponseId: "",
    headers: {},
  });
  registerStream(firstKey, entry(firstController));
  registerStream(secondKey, entry(secondController));
  const deferred = runWhenAccountStreamsDrained(accountId, () => {
    resetCalled = true;
  });

  assert.equal(deferred, true);
  assert.equal(resetCalled, false);
  removeStream(firstKey);
  assert.equal(resetCalled, false);
  assert.equal(firstController.signal.aborted, false);
  assert.equal(secondController.signal.aborted, false);

  removeStream(secondKey);
  assert.equal(resetCalled, true);
  assert.equal(firstController.signal.aborted, false);
  assert.equal(secondController.signal.aborted, false);
});

test("WAF during personalization fails closed without retrying or rotating accounts", () => {
  const action = classifyRetryAction(new WafChallengeError());
  assert.equal(action.retryable, false);
  assert.equal(action.switchAccount, false);
  assert.equal(action.forceNewChat, false);
  assert.equal(action.retryAfterMs, 0);
  assert.equal(action.reason, "anti_bot");
});


test("stream registry transfer is atomic for deferred WAF context resets", () => {
  const accountId = "waf-stream-transfer";
  const originalKey = "waf-stream-transfer-original";
  const retryKey = "waf-stream-transfer-retry";
  const originalController = new AbortController();
  const retryController = new AbortController();
  let resetCalled = false;

  const entry = (abortController: AbortController) => ({
    abortController,
    accountId,
    uiSessionId: "waf-stream-transfer-session",
    targetResponseId: "",
    headers: {},
  });
  registerStream(originalKey, entry(originalController));
  registerStream(retryKey, entry(retryController));
  runWhenAccountStreamsDrained(accountId, () => {
    resetCalled = true;
  });

  assert.equal(transferStream(retryKey, originalKey, ""), true);
  assert.equal(getStream(retryKey), undefined);
  assert.equal(getStream(originalKey)?.abortController, retryController);
  assert.equal(hasActiveStreamsForAccount(accountId), true);
  assert.equal(resetCalled, false);
  assert.equal(retryController.signal.aborted, false);

  removeStream(originalKey);
  assert.equal(resetCalled, true);
  assert.equal(retryController.signal.aborted, false);
});

test("stream transfer drains the superseded account without draining the new one", () => {
  const oldAccountId = "waf-stream-transfer-old-account";
  const newAccountId = "waf-stream-transfer-new-account";
  const originalKey = "waf-stream-transfer-cross-original";
  const retryKey = "waf-stream-transfer-cross-retry";
  let oldAccountReset = false;
  let newAccountReset = false;

  const entry = (accountId: string) => ({
    abortController: new AbortController(),
    accountId,
    uiSessionId: "waf-stream-transfer-cross-session",
    targetResponseId: "",
    headers: {},
  });
  registerStream(originalKey, entry(oldAccountId));
  registerStream(retryKey, entry(newAccountId));
  runWhenAccountStreamsDrained(oldAccountId, () => {
    oldAccountReset = true;
  });
  runWhenAccountStreamsDrained(newAccountId, () => {
    newAccountReset = true;
  });

  assert.equal(transferStream(retryKey, originalKey, ""), true);
  assert.equal(oldAccountReset, true);
  assert.equal(newAccountReset, false);
  assert.equal(hasActiveStreamsForAccount(oldAccountId), false);
  assert.equal(hasActiveStreamsForAccount(newAccountId), true);

  removeStream(originalKey);
  assert.equal(newAccountReset, true);
});


test("stream transfer drains the source account when the destination key is empty", () => {
  const sourceAccountId = "waf-stream-transfer-source-only";
  const destinationAccountId = "waf-stream-transfer-destination-only";
  const sourceKey = "waf-stream-transfer-source-only-key";
  const destinationKey = "waf-stream-transfer-empty-target-key";
  const destinationOtherKey = "waf-stream-transfer-destination-other-key";
  let sourceAccountReset = false;
  let destinationAccountReset = false;

  const entry = (accountId: string) => ({
    abortController: new AbortController(),
    accountId,
    uiSessionId: "waf-stream-transfer-empty-target-session",
    targetResponseId: "",
    headers: {},
  });
  registerStream(sourceKey, entry(sourceAccountId));
  registerStream(destinationOtherKey, entry(destinationAccountId));
  runWhenAccountStreamsDrained(sourceAccountId, () => {
    sourceAccountReset = true;
  });
  runWhenAccountStreamsDrained(destinationAccountId, () => {
    destinationAccountReset = true;
  });

  assert.equal(transferStream(sourceKey, destinationKey, ""), true);
  assert.equal(sourceAccountReset, false);
  assert.equal(destinationAccountReset, false);
  assert.equal(hasActiveStreamsForAccount(sourceAccountId), true);
  assert.equal(hasActiveStreamsForAccount(destinationAccountId), true);
  assert.equal(getStream(destinationKey)?.accountId, sourceAccountId);

  removeStream(destinationKey);
  assert.equal(sourceAccountReset, true);
  assert.equal(destinationAccountReset, false);
  removeStream(destinationOtherKey);
  assert.equal(destinationAccountReset, true);
});
