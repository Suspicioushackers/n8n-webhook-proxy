import {
  extractAuthToken,
  readBoundedBody,
  verifyHmacSha256,
  verifySharedSecret,
} from "./auth";

interface OptionalSecrets {
  PROXY_AUTH_TOKEN?: string;
  WEBHOOK_HMAC_SECRET?: string;
  ORIGIN_SHARED_SECRET?: string;
}

export type ProxyEnv = Env & OptionalSecrets;

const DEFAULT_ALLOWED_PREFIXES = [
  "/webhook/",
  "/webhook-test/",
  "/webhook-waiting/",
];

const DEFAULT_MAX_BODY_BYTES = 1048576; // 1 MiB

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
]);

function jsonResponse(
  data: Record<string, unknown>,
  status = 200,
): Response {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
    },
  });
}

function parseAllowedPrefixes(raw: string | undefined): string[] {
  if (!raw || raw.trim().length === 0) {
    return DEFAULT_ALLOWED_PREFIXES;
  }
  return raw
    .split(",")
    .map((prefix) => prefix.trim())
    .filter((prefix) => prefix.startsWith("/"));
}

function parseMaxBodyBytes(raw: string | undefined): number {
  if (!raw) {
    return DEFAULT_MAX_BODY_BYTES;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0
    ? parsed
    : DEFAULT_MAX_BODY_BYTES;
}

function isAllowedPath(pathname: string, prefixes: string[]): boolean {
  // Reject directory traversal segments before checking allowlisted webhook prefixes.
  const segments = pathname.split("/");
  if (segments.some((segment) => segment === ".." || segment === ".")) {
    return false;
  }
  return prefixes.some((prefix) => pathname.startsWith(prefix));
}

function buildUpstreamHeaders(
  incoming: Request,
  originUrl: URL,
  originSharedSecret: string | undefined,
  rebufferedBody: boolean,
): Headers {
  const headers = new Headers();

  incoming.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) {
      return;
    }
    if (lower === "x-n8n-proxy-secret") {
      // Never allow clients to spoof the Worker-to-origin shared header.
      return;
    }
    if (rebufferedBody && lower === "content-length") {
      return;
    }
    headers.set(key, value);
  });

  const incomingUrl = new URL(incoming.url);
  headers.set("X-Forwarded-Host", incomingUrl.host);
  headers.set("X-Forwarded-Proto", incomingUrl.protocol.replace(":", ""));
  headers.set("Host", originUrl.host);

  if (originSharedSecret && originSharedSecret.length > 0) {
    headers.set("X-N8N-Proxy-Secret", originSharedSecret);
  }

  return headers;
}

export default {
  async fetch(
    request: Request,
    env: ProxyEnv,
    _ctx: ExecutionContext,
  ): Promise<Response> {
    const requestId = crypto.randomUUID();
    const requestUrl = new URL(request.url);

    if (requestUrl.pathname === "/healthz") {
      return jsonResponse({ ok: true, service: "n8n-webhook-proxy", requestId });
    }

    const allowedPrefixes = parseAllowedPrefixes(env.ALLOWED_PATH_PREFIXES);
    if (!isAllowedPath(requestUrl.pathname, allowedPrefixes)) {
      console.log(
        JSON.stringify({
          level: "info",
          event: "path_rejected",
          requestId,
          method: request.method,
          path: requestUrl.pathname,
        }),
      );
      return jsonResponse({ error: "Not found", requestId }, 404);
    }

    let originUrl: URL;
    try {
      originUrl = new URL(env.N8N_ORIGIN_URL);
      if (originUrl.protocol !== "https:" && originUrl.protocol !== "http:") {
        throw new Error("Unsupported origin protocol");
      }
    } catch (error) {
      console.error(
        JSON.stringify({
          level: "error",
          event: "invalid_origin_config",
          requestId,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return jsonResponse(
        { error: "Upstream origin is misconfigured", requestId },
        500,
      );
    }

    // 1. Optional shared-token authentication (Authorization: Bearer or X-Webhook-Secret)
    if (env.PROXY_AUTH_TOKEN && env.PROXY_AUTH_TOKEN.length > 0) {
      const providedToken = extractAuthToken(request);
      if (
        !providedToken ||
        !(await verifySharedSecret(providedToken, env.PROXY_AUTH_TOKEN))
      ) {
        console.log(
          JSON.stringify({
            level: "warn",
            event: "auth_token_rejected",
            requestId,
            path: requestUrl.pathname,
          }),
        );
        return jsonResponse({ error: "Unauthorized", requestId }, 401);
      }
    }

    const maxBodyBytes = parseMaxBodyBytes(env.MAX_BODY_BYTES);
    let forwardBody: BodyInit | null = request.body;
    let rebufferedBody = false;

    // 2. Optional HMAC-SHA256 webhook signature verification (requires bounded body read)
    if (env.WEBHOOK_HMAC_SECRET && env.WEBHOOK_HMAC_SECRET.length > 0) {
      const signatureHeader =
        request.headers.get("X-Hub-Signature-256") ??
        request.headers.get("X-Signature-256");

      if (!signatureHeader) {
        console.log(
          JSON.stringify({
            level: "warn",
            event: "hmac_missing",
            requestId,
            path: requestUrl.pathname,
          }),
        );
        return jsonResponse({ error: "Missing webhook signature", requestId }, 401);
      }

      const bodyResult = await readBoundedBody(request, maxBodyBytes);
      if (!bodyResult.ok) {
        console.log(
          JSON.stringify({
            level: "warn",
            event: "payload_too_large",
            requestId,
            path: requestUrl.pathname,
          }),
        );
        return jsonResponse({ error: bodyResult.error, requestId }, bodyResult.status);
      }

      const validSignature = await verifyHmacSha256(
        bodyResult.body,
        signatureHeader,
        env.WEBHOOK_HMAC_SECRET,
      );

      if (!validSignature) {
        console.log(
          JSON.stringify({
            level: "warn",
            event: "hmac_invalid",
            requestId,
            path: requestUrl.pathname,
          }),
        );
        return jsonResponse({ error: "Invalid webhook signature", requestId }, 401);
      }

      forwardBody =
        request.method === "GET" || request.method === "HEAD"
          ? null
          : bodyResult.body;
      rebufferedBody = true;
    } else {
      const contentLengthHeader = request.headers.get("Content-Length");
      if (contentLengthHeader !== null) {
        const declaredLength = Number.parseInt(contentLengthHeader, 10);
        if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
          return jsonResponse(
            {
              error: `Payload exceeds maximum allowed size of ${maxBodyBytes} bytes`,
              requestId,
            },
            413,
          );
        }
      }
      if (request.method === "GET" || request.method === "HEAD") {
        forwardBody = null;
      }
    }

    const upstreamUrl = new URL(
      `${requestUrl.pathname}${requestUrl.search}`,
      originUrl,
    );

    const upstreamHeaders = buildUpstreamHeaders(
      request,
      originUrl,
      env.ORIGIN_SHARED_SECRET,
      rebufferedBody,
    );

    try {
      const upstreamResponse = await fetch(upstreamUrl.toString(), {
        method: request.method,
        headers: upstreamHeaders,
        body: forwardBody,
        redirect: "manual",
      });

      console.log(
        JSON.stringify({
          level: "info",
          event: "webhook_forwarded",
          requestId,
          method: request.method,
          path: requestUrl.pathname,
          upstreamStatus: upstreamResponse.status,
        }),
      );

      const responseHeaders = new Headers(upstreamResponse.headers);
      responseHeaders.set("X-Proxy-Request-Id", requestId);

      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: responseHeaders,
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          level: "error",
          event: "upstream_fetch_failed",
          requestId,
          path: requestUrl.pathname,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return jsonResponse(
        { error: "Upstream n8n webhook unreachable", requestId },
        502,
      );
    }
  },
} satisfies ExportedHandler<Env>;
