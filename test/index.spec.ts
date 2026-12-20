import { afterEach, describe, expect, it, vi } from "vitest";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env as baseEnv } from "cloudflare:workers";
import worker, { type ProxyEnv } from "../src/index";

async function signHmacSha256(body: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(body),
  );
  const hex = Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256=${hex}`;
}

function makeEnv(overrides: Partial<ProxyEnv> = {}): ProxyEnv {
  return {
    ...baseEnv,
    N8N_ORIGIN_URL: "https://n8n-origin.example.com",
    ALLOWED_PATH_PREFIXES: "/webhook/,/webhook-test/,/webhook-waiting/",
    MAX_BODY_BYTES: "1048576",
    ...overrides,
  };
}

describe("n8n-webhook-proxy Worker", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("responds to /healthz without calling upstream", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const ctx = createExecutionContext();
    const request = new Request("https://edge.example.com/healthz");

    const response = await worker.fetch(request, makeEnv(), ctx);
    await waitOnExecutionContext(ctx);

    expect(response.status).toBe(200);
    const json = (await response.json()) as { ok: boolean; service: string };
    expect(json.ok).toBe(true);
    expect(json.service).toBe("n8n-webhook-proxy");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("blocks non-webhook n8n UI/API paths and traversal attempts", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const blockedPaths = [
      "/",
      "/rest/login",
      "/api/v1/workflows",
      "/webhook/../rest/workflows",
    ];

    for (const path of blockedPaths) {
      const ctx = createExecutionContext();
      const response = await worker.fetch(
        new Request(`https://edge.example.com${path}`, { method: "GET" }),
        makeEnv(),
        ctx,
      );
      await waitOnExecutionContext(ctx);
      expect(response.status).toBe(404);
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("forwards allowed webhook requests, preserves query, strips spoofed header, and injects origin secret", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        const headers = new Headers(init?.headers);
        expect(url).toBe(
          "https://n8n-origin.example.com/webhook/order-created?source=stripe",
        );
        expect(init?.method).toBe("POST");
        expect(headers.get("X-N8N-Proxy-Secret")).toBe("trusted-origin-secret");
        expect(headers.get("X-Forwarded-Host")).toBe("edge.example.com");
        expect(headers.get("X-Forwarded-Proto")).toBe("https");
        expect(headers.get("Host")).toBe("n8n-origin.example.com");

        return Response.json({ received: true }, { status: 202 });
      });

    const ctx = createExecutionContext();
    const request = new Request(
      "https://edge.example.com/webhook/order-created?source=stripe",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-N8N-Proxy-Secret": "attacker-spoofed-value",
        },
        body: JSON.stringify({ event: "checkout.completed" }),
      },
    );

    const response = await worker.fetch(
      request,
      makeEnv({ ORIGIN_SHARED_SECRET: "trusted-origin-secret" }),
      ctx,
    );
    await waitOnExecutionContext(ctx);

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(response.status).toBe(202);
    expect(response.headers.get("X-Proxy-Request-Id")).toBeTruthy();
    expect(await response.json()).toEqual({ received: true });
  });

  it("enforces PROXY_AUTH_TOKEN when configured", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(Response.json({ ok: true }, { status: 200 }));

    const env = makeEnv({ PROXY_AUTH_TOKEN: "super-secret-token" });

    // Missing token
    const ctx1 = createExecutionContext();
    const unauth = await worker.fetch(
      new Request("https://edge.example.com/webhook/test", { method: "POST" }),
      env,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(unauth.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Valid Bearer token
    const ctx2 = createExecutionContext();
    const bearerRes = await worker.fetch(
      new Request("https://edge.example.com/webhook/test", {
        method: "POST",
        headers: { Authorization: "Bearer super-secret-token" },
      }),
      env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(bearerRes.status).toBe(200);

    // Valid X-Webhook-Secret header
    const ctx3 = createExecutionContext();
    const headerRes = await worker.fetch(
      new Request("https://edge.example.com/webhook/test", {
        method: "POST",
        headers: { "X-Webhook-Secret": "super-secret-token" },
      }),
      env,
      ctx3,
    );
    await waitOnExecutionContext(ctx3);
    expect(headerRes.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("verifies HMAC-SHA256 signatures and rejects oversized payloads", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(Response.json({ verified: true }, { status: 200 }));

    const secret = "hmac-signing-key";
    const env = makeEnv({
      WEBHOOK_HMAC_SECRET: secret,
      MAX_BODY_BYTES: "64",
    });

    const payload = JSON.stringify({ id: 123 });
    const validSig = await signHmacSha256(payload, secret);

    // Invalid signature
    const ctx1 = createExecutionContext();
    const badRes = await worker.fetch(
      new Request("https://edge.example.com/webhook-test/gh", {
        method: "POST",
        headers: { "X-Hub-Signature-256": "sha256=" + "0".repeat(64) },
        body: payload,
      }),
      env,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(badRes.status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Oversized payload
    const largePayload = "x".repeat(128);
    const largeSig = await signHmacSha256(largePayload, secret);
    const ctx2 = createExecutionContext();
    const tooLargeRes = await worker.fetch(
      new Request("https://edge.example.com/webhook-test/gh", {
        method: "POST",
        headers: { "X-Hub-Signature-256": largeSig },
        body: largePayload,
      }),
      env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(tooLargeRes.status).toBe(413);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Valid signature & size
    const ctx3 = createExecutionContext();
    const okRes = await worker.fetch(
      new Request("https://edge.example.com/webhook-test/gh", {
        method: "POST",
        headers: { "X-Hub-Signature-256": validSig },
        body: payload,
      }),
      env,
      ctx3,
    );
    await waitOnExecutionContext(ctx3);
    expect(okRes.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("returns 502 structured JSON when upstream n8n fetch throws", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(
      new Error("Origin connection refused"),
    );

    const ctx = createExecutionContext();
    const response = await worker.fetch(
      new Request("https://edge.example.com/webhook/down", { method: "POST" }),
      makeEnv(),
      ctx,
    );
    await waitOnExecutionContext(ctx);

    expect(response.status).toBe(502);
    const json = (await response.json()) as { error: string; requestId: string };
    expect(json.error).toBe("Upstream n8n webhook unreachable");
    expect(json.requestId).toBeTruthy();
  });
});
