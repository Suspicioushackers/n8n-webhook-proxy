const textEncoder = new TextEncoder();

export interface BoundedBodyResult {
  ok: true;
  body: ArrayBuffer;
}

export interface BoundedBodyError {
  ok: false;
  status: 413;
  error: string;
}

/**
 * Extracts a bearer token from Authorization or a custom X-Webhook-Secret header.
 */
export function extractAuthToken(request: Request): string | null {
  const authHeader = request.headers.get("Authorization");
  if (authHeader) {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }

  const headerSecret = request.headers.get("X-Webhook-Secret");
  if (headerSecret && headerSecret.trim().length > 0) {
    return headerSecret.trim();
  }

  return null;
}

/**
 * Constant-time string comparison by hashing both inputs to fixed 256-bit digests first.
 */
export async function verifySharedSecret(
  provided: string,
  expected: string,
): Promise<boolean> {
  const [providedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(provided)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected)),
  ]);

  return crypto.subtle.timingSafeEqual(providedDigest, expectedDigest);
}

/**
 * Decodes a 64-character hex SHA-256 signature (optionally prefixed with "sha256=").
 */
export function parseSha256Signature(headerValue: string): Uint8Array | null {
  const trimmed = headerValue.trim();
  const hex = trimmed.toLowerCase().startsWith("sha256=")
    ? trimmed.slice("sha256=".length)
    : trimmed;

  if (!/^[0-9a-f]{64}$/i.test(hex)) {
    return null;
  }

  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Verifies an HMAC-SHA256 signature against raw body bytes using Web Crypto.
 */
export async function verifyHmacSha256(
  body: ArrayBuffer,
  signatureHeader: string,
  secret: string,
): Promise<boolean> {
  const providedBytes = parseSha256Signature(signatureHeader);
  if (!providedBytes) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const expectedMac = await crypto.subtle.sign("HMAC", key, body);
  return crypto.subtle.timingSafeEqual(expectedMac, providedBytes);
}

/**
 * Reads a request body into an ArrayBuffer while enforcing a strict byte ceiling
 * to protect the Worker's 128 MB memory budget.
 */
export async function readBoundedBody(
  request: Request,
  maxBytes: number,
): Promise<BoundedBodyResult | BoundedBodyError> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Payload exceeds maximum allowed size of ${maxBytes} bytes`,
      };
    }
  }

  if (!request.body) {
    return { ok: true, body: new ArrayBuffer(0) };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel("Payload too large");
        return {
          ok: false,
          status: 413,
          error: `Payload exceeds maximum allowed size of ${maxBytes} bytes`,
        };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, body: combined.buffer };
}
