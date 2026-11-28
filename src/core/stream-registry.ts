import { metrics } from "./metrics.js";

const accountDrainListeners = new Map<string, Set<() => void>>();

const activeStreams = new Map<
  string,
  {
    abortController: AbortController;
    accountId: string;
    uiSessionId: string;
    targetResponseId: string;
    headers: Record<string, string>;
    /** True once at least one model chunk reached the client. */
    emittedChunk: boolean;
  }
>();

export function registerStream(
  key: string,
  entry: {
    abortController: AbortController;
    accountId: string;
    uiSessionId: string;
    targetResponseId: string;
    headers: Record<string, string>;
  },
): void {
  const existing = activeStreams.get(key);
  if (existing && existing.abortController !== entry.abortController) {
    existing.abortController.abort();
  }

  activeStreams.set(key, { emittedChunk: false, ...entry });
  metrics.gauge("streams.active", activeStreams.size);
  if (existing && existing.accountId !== entry.accountId) {
    notifyAccountStreamsDrained(existing.accountId);
  }
}

export function getStream(key: string): ReturnType<typeof activeStreams.get> {
  return activeStreams.get(key);
}

/**
 * Atomically move a live stream to its public/original key.
 *
 * Unlike removeStream()+registerStream(), this never exposes a false
 * zero-active-stream window to deferred account cleanup. If the destination
 * already tracks the previous attempt, it is superseded as in registerStream.
 */
export function transferStream(
  fromKey: string,
  toKey: string,
  targetResponseId?: string,
): boolean {
  if (fromKey === toKey) return activeStreams.has(fromKey);
  const source = activeStreams.get(fromKey);
  if (!source) return false;

  const previousTarget = activeStreams.get(toKey);
  if (
    previousTarget &&
    previousTarget.abortController !== source.abortController
  ) {
    previousTarget.abortController.abort();
  }

  activeStreams.delete(fromKey);
  activeStreams.set(toKey, {
    ...source,
    ...(targetResponseId === undefined ? {} : { targetResponseId }),
  });
  metrics.gauge("streams.active", activeStreams.size);

  // Both identities can lose their final registered stream during a transfer:
  // the source account loses the moved entry, and the destination's previous
  // account loses the entry it replaced. Notify both; the drain check makes
  // same-account notifications harmless and avoids duplicate callbacks.
  const affectedAccounts = new Set([
    source.accountId,
    ...(previousTarget ? [previousTarget.accountId] : []),
  ]);
  for (const accountId of affectedAccounts) {
    notifyAccountStreamsDrained(accountId);
  }
  return true;
}

export function getStreamKeysBySessionId(sessionId: string): string[] {
  const keys: string[] = [];
  for (const [key, entry] of activeStreams.entries()) {
    if (entry.uiSessionId === sessionId) {
      keys.push(key);
    }
  }
  return keys;
}

export function getStreamKeyBySessionAndResponse(
  sessionId: string,
  responseId: string,
): string | undefined {
  for (const [key, entry] of activeStreams.entries()) {
    if (
      entry.uiSessionId === sessionId &&
      entry.targetResponseId === responseId
    ) {
      return key;
    }
  }
  return undefined;
}

export function removeStream(key: string): void {
  const removed = activeStreams.get(key);
  activeStreams.delete(key);
  metrics.gauge("streams.active", activeStreams.size);
  if (removed) notifyAccountStreamsDrained(removed.accountId);
}

export function hasActiveStreamsForAccount(accountId: string): boolean {
  for (const entry of activeStreams.values()) {
    if (entry.accountId === accountId) return true;
  }
  return false;
}

/**
 * Run a context-reset callback only after all streams for this account have
 * drained. Returns true when the callback had to be deferred.
 */
export function runWhenAccountStreamsDrained(
  accountId: string,
  callback: () => void,
): boolean {
  if (!hasActiveStreamsForAccount(accountId)) {
    callback();
    return false;
  }
  let listeners = accountDrainListeners.get(accountId);
  if (!listeners) {
    listeners = new Set();
    accountDrainListeners.set(accountId, listeners);
  }
  listeners.add(callback);
  return true;
}

function notifyAccountStreamsDrained(accountId: string): void {
  if (hasActiveStreamsForAccount(accountId)) return;
  const listeners = accountDrainListeners.get(accountId);
  if (!listeners) return;
  accountDrainListeners.delete(accountId);
  for (const callback of listeners) {
    try {
      callback();
    } catch {
      // A cleanup callback must not break stream finalization.
    }
  }
}

/**
 * Mark a stream as having emitted at least one model chunk to the client.
 * The emit-aware supersede uses this to avoid killing a generation the client
 * has not consumed yet (e.g. a parallel title request racing the main stream).
 */
export function markStreamEmitted(key: string): void {
  const entry = activeStreams.get(key);
  if (entry) {
    entry.emittedChunk = true;
  }
}

export function updateStreamTargetResponseId(
  key: string,
  targetResponseId: string,
): void {
  const entry = activeStreams.get(key);
  if (entry) {
    entry.targetResponseId = targetResponseId;
  }
}

export function updateStreamSessionId(key: string, uiSessionId: string): void {
  const entry = activeStreams.get(key);
  if (entry) {
    entry.uiSessionId = uiSessionId;
  }
}
