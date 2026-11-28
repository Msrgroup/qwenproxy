/**
 * Diagnostic test for personalization flow.
 * Tests the header chain: auth-playwright.ts → playwright.ts → Qwen API
 */

import { test } from "node:test";
import assert from "node:assert/strict";

process.env.TEST_MOCK_QWEN_AUTH = "true";

test("Personalization: getQwenHeaders returns valid header structure", async () => {
  const { getQwenHeaders } = await import("../services/auth-playwright.ts");

  const result = await getQwenHeaders(false, undefined);

  assert.ok(result.headers, "headers should exist");
  assert.ok(
    typeof result.headers.cookie === "string",
    "cookie should be string",
  );
  assert.ok(
    typeof result.headers["user-agent"] === "string",
    "user-agent should be string",
  );
  assert.ok(
    typeof result.headers["bx-v"] === "string",
    "bx-v should be string",
  );
  assert.strictEqual(result.chatSessionId, "", "chatSessionId should be empty");
  assert.strictEqual(
    result.parentMessageId,
    null,
    "parentMessageId should be null",
  );
});

test("Personalization: getQwenHeaders with forceNew returns fresh headers", async () => {
  const { getQwenHeaders } = await import("../services/auth-playwright.ts");

  const result2 = await getQwenHeaders(true, undefined);

  assert.ok(result2.headers, "headers should exist after forceNew");
  assert.ok(
    typeof result2.headers.cookie === "string",
    "cookie should be string",
  );
});

test("Personalization: syncQwenRequestPersonalization handles 401 gracefully", async () => {
  // This test verifies that syncQwenRequestPersonalization doesn't throw
  // when the API returns 401 — it should return silently (non-fatal)

  let fetchCallCount = 0;
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (...args: Parameters<typeof fetch>) => {
    fetchCallCount++;
    const url =
      typeof args[0] === "string" ? args[0] : args[0]?.toString() || "";

    if (url.includes("/api/v2/users/user/settings/update")) {
      return new Response(
        JSON.stringify({
          success: false,
          request_id: "test-123",
          data: { code: "Unauthorized", details: "401 Não Autorizado" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("/api/v2/users/user/settings")) {
      return new Response(
        JSON.stringify({
          success: true,
          data: { personalization: { instruction: "test" } },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return originalFetch(...args);
  }) as typeof globalThis.fetch;

  try {
    const { syncQwenRequestPersonalization } =
      await import("../services/qwen.ts");

    // Should NOT throw — non-fatal
    await syncQwenRequestPersonalization("test instruction", undefined, {
      model: "qwen3.7-plus",
      toolsCount: 0,
      sessionId: null,
      promptChars: 100,
    });

    // If we get here, the function didn't throw — correct behavior
    assert.ok(true, "syncQwenRequestPersonalization should not throw on 401");
  } catch (err) {
    assert.fail(
      `syncQwenRequestPersonalization should NOT throw on 401, but got: ${(err as Error).message}`,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Personalization: buildCapturedQwenHeaders includes all required fields", async () => {
  // Verify that the headers built for personalization POST include cookie, bx-ua, etc.
  const { getQwenHeaders } = await import("../services/auth-playwright.ts");
  const { buildQwenRequestHeaders } =
    await import("../services/qwen-headers.ts");

  const { headers } = await getQwenHeaders(false, undefined);

  const requestHeaders = buildQwenRequestHeaders({
    cookie: headers["cookie"],
    userAgent: headers["user-agent"],
    bxUa: headers["bx-ua"],
    bxUmidtoken: headers["bx-umidtoken"],
    bxV: headers["bx-v"],
    extra: { Referer: "https://chat.qwen.ai/settings/personalization" },
  });

  assert.ok(requestHeaders["Cookie"], "Cookie should be present");
  assert.ok(requestHeaders["User-Agent"], "User-Agent should be present");
  assert.ok(requestHeaders["bx-v"], "bx-v should be present");
  assert.ok(requestHeaders["Origin"], "Origin should be present");
  assert.ok(requestHeaders["X-Request-Id"], "X-Request-Id should be present");
  // Aligned with the real client: bx-ua/bx-umidtoken are NOT injected as
  // headers by default (QWEN_SEND_BX_UA=false) — the WAF carries them as
  // cookies. Only bx-v travels as a header.
  assert.equal(
    "bx-ua" in requestHeaders,
    false,
    "bx-ua must not be sent by default (matches the real client)",
  );
  assert.equal(
    "bx-umidtoken" in requestHeaders,
    false,
    "bx-umidtoken must not be sent by default (matches the real client)",
  );
});

test("Personalization: isAuthMockEnabled returns true in test mode", async () => {
  const { isAuthMockEnabled } = await import("../services/auth-playwright.ts");
  assert.strictEqual(
    isAuthMockEnabled(),
    true,
    "should be mock enabled in test",
  );
});

test("Personalization: error propagation from syncQwenRequestPersonalization", async () => {
  // Verify that even if the POST fails with a non-401 error, it doesn't throw
  let fetchCallCount = 0;
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (...args: Parameters<typeof fetch>) => {
    fetchCallCount++;
    const url =
      typeof args[0] === "string" ? args[0] : args[0]?.toString() || "";

    if (url.includes("/api/v2/users/user/settings/update")) {
      return new Response(
        JSON.stringify({
          success: false,
          data: { code: "ServerError", details: "Internal error" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return originalFetch(...args);
  }) as typeof globalThis.fetch;

  try {
    const { syncQwenRequestPersonalization } =
      await import("../services/qwen.ts");

    // Should NOT throw — non-fatal
    await syncQwenRequestPersonalization("test instruction", undefined, {
      model: "qwen3.7-plus",
    });

    assert.ok(true, "should not throw on server error");
  } catch (err) {
    assert.fail(
      `should NOT throw on server error, but got: ${(err as Error).message}`,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("Personalization: structured WAF challenge on settings GET is terminal", async () => {
  const originalRealFlow = process.env.TEST_PERSONALIZATION_REAL_FLOW;
  process.env.TEST_PERSONALIZATION_REAL_FLOW = "true";
  const originalFetch = globalThis.fetch;
  let updateCalls = 0;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/api/v2/users/user/settings/update")) {
      updateCalls++;
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/api/v2/users/user/settings")) {
      return new Response(
        JSON.stringify({ success: false, data: { code: "waf_challenge" } }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      );
    }
    return originalFetch(input, init);
  }) as typeof globalThis.fetch;

  try {
    const { syncQwenRequestPersonalization } = await import("../services/qwen.ts");
    const { WafChallengeError } = await import("../services/qwen-errors.ts");
    await assert.rejects(
      syncQwenRequestPersonalization("test instruction", "waf-get-test", {
        model: "qwen3.7-plus",
      }),
      (error: unknown) => error instanceof WafChallengeError,
    );
    assert.equal(updateCalls, 0, "a WAF-blocked GET must not be followed by a POST");
  } finally {
    if (originalRealFlow === undefined) {
      delete process.env.TEST_PERSONALIZATION_REAL_FLOW;
    } else {
      process.env.TEST_PERSONALIZATION_REAL_FLOW = originalRealFlow;
    }
    globalThis.fetch = originalFetch;
  }
});

test("Personalization: structured WAF challenge on settings update stays terminal", async () => {
  const originalRealFlow = process.env.TEST_PERSONALIZATION_REAL_FLOW;
  process.env.TEST_PERSONALIZATION_REAL_FLOW = "true";
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/api/v2/users/user/settings/update")) {
      return new Response(
        JSON.stringify({ success: false, data: { code: "waf_challenge" } }),
        { status: 401, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v2/users/user/settings")) {
      return new Response(
        JSON.stringify({
          success: true,
          data: {
            personalization: { instruction: "previous instruction", enable_for_new_chat: true },
            ui: { largeTextAsFile: false, splitLargeChunks: false, autoTags: false, title: { auto: false } },
            mcp_remind: false,
            memory: { enable_memory: false, enable_history_memory: false },
            tools_enabled: { web_search: false, code_interpreter: false },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return originalFetch(input, init);
  }) as typeof globalThis.fetch;

  try {
    const { syncQwenRequestPersonalization } = await import("../services/qwen.ts");
    const { WafChallengeError } = await import("../services/qwen-errors.ts");
    const { classifyRetryAction } = await import("../routes/chat/retry-policy.ts");
    let caught: unknown;
    try {
      await syncQwenRequestPersonalization("new instruction", "waf-post-test", {
        model: "qwen3.7-plus",
      });
    } catch (error) {
      caught = error;
    }
    assert.ok(caught instanceof WafChallengeError);
    const policy = classifyRetryAction(caught);
    assert.equal(policy.reason, "anti_bot");
    assert.equal(policy.retryable, false);
    assert.equal(policy.switchAccount, false);
  } finally {
    if (originalRealFlow === undefined) {
      delete process.env.TEST_PERSONALIZATION_REAL_FLOW;
    } else {
      process.env.TEST_PERSONALIZATION_REAL_FLOW = originalRealFlow;
    }
    globalThis.fetch = originalFetch;
  }
});


test("Personalization: structured WAF 401 is not treated as expired authentication", async () => {
  const { isBrowserUnauthorizedPayload } = await import("../services/qwen.ts");
  const waf = JSON.stringify({ success: false, data: { code: "waf_challenge" } });
  const unauthorized = JSON.stringify({ success: false, data: { code: "Unauthorized" } });

  assert.equal(
    isBrowserUnauthorizedPayload(401, "application/json", waf),
    false,
    "a WAF denial must not trigger token refresh or request replay",
  );
  assert.equal(
    isBrowserUnauthorizedPayload(401, "application/json", unauthorized),
    true,
    "a genuine unauthorized response must still trigger token refresh",
  );
  assert.equal(
    isBrowserUnauthorizedPayload(401, "text/html", "<html>login</html>"),
    true,
    "an unstructured 401 must retain the existing auth-refresh behavior",
  );
});


test("Personalization: disabling GET verification skips settings reads but still requires POST echo", async () => {
  const { config } = await import("../core/config.ts");
  const originalVerifyGet = config.qwen.personalizationVerifyGet;
  const originalRealFlow = process.env.TEST_PERSONALIZATION_REAL_FLOW;
  process.env.TEST_PERSONALIZATION_REAL_FLOW = "true";
  const originalFetch = globalThis.fetch;
  const instruction = "verified by update response only";
  let getCalls = 0;
  let updateCalls = 0;
  config.qwen.personalizationVerifyGet = false;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/api/v2/users/user/settings/update")) {
      updateCalls++;
      return new Response(
        JSON.stringify({
          success: true,
          data: { personalization: { instruction, enable_for_new_chat: true } },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v2/users/user/settings")) {
      getCalls++;
      return new Response(
        JSON.stringify({ success: true, data: { personalization: {} } }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return originalFetch(input, init);
  }) as typeof globalThis.fetch;

  try {
    const { syncQwenRequestPersonalization } = await import("../services/qwen.ts");
    const applied = await syncQwenRequestPersonalization(
      instruction,
      "personalization-no-get-test",
      { model: "qwen3.7-plus", forceSync: true },
    );
    assert.equal(applied, true);
    assert.equal(getCalls, 0, "verify-get=false must skip the settings GET");
    assert.equal(updateCalls, 1, "the personalization update must still be sent once");
  } finally {
    if (originalRealFlow === undefined) {
      delete process.env.TEST_PERSONALIZATION_REAL_FLOW;
    } else {
      process.env.TEST_PERSONALIZATION_REAL_FLOW = originalRealFlow;
    }
    config.qwen.personalizationVerifyGet = originalVerifyGet;
    globalThis.fetch = originalFetch;
  }
});
