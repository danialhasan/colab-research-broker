import { createHash, timingSafeEqual } from "node:crypto";
import { Effect } from "effect";
import { AuthError } from "./errors.js";

/**
 * Constant-time bearer secret verification using SHA-256 digests + timingSafeEqual.
 * Hashing both inputs guarantees equal 32-byte buffers so length differences never leak.
 */
export function verifyBearerTokenConstantTime(provided: string, expected: string): boolean {
  if (!provided || !expected || provided.length === 0 || expected.length === 0) {
    return false;
  }
  const providedDigest = createHash("sha256").update(provided, "utf8").digest();
  const expectedDigest = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(providedDigest, expectedDigest);
}

export function extractBearerToken(authorizationHeader: string | undefined | null): string | null {
  if (!authorizationHeader) {
    return null;
  }
  const trimmed = authorizationHeader.trim();
  const spaceIdx = trimmed.indexOf(" ");
  if (spaceIdx === -1) {
    return null;
  }
  const scheme = trimmed.slice(0, spaceIdx);
  if (scheme.toLowerCase() !== "bearer") {
    return null;
  }
  const token = trimmed.slice(spaceIdx + 1).trim();
  return token.length > 0 ? token : null;
}

export function verifyAuthorizationHeader(
  authorizationHeader: string | undefined | null,
  expectedToken: string,
  accessScopes?: (token: string) => readonly string[] | undefined,
): Effect.Effect<readonly string[] | undefined, AuthError> {
  return Effect.try({
    try: () => {
      if (!expectedToken || expectedToken.trim().length < 16) {
        throw new AuthError({
          message: "Broker authentication token is not configured.",
        });
      }
      const provided = extractBearerToken(authorizationHeader);
      if (!provided) {
        throw new AuthError({
          message: "Missing Authorization: Bearer token.",
        });
      }
      // Static credentials retain the broker's original unrestricted access.
      if (verifyBearerTokenConstantTime(provided, expectedToken.trim())) return undefined;
      const scopes = accessScopes?.(provided);
      if (!scopes) throw new AuthError({ message: "Invalid bearer token." });
      return scopes;
    },
    catch: (err) =>
      err instanceof AuthError
        ? err
        : new AuthError({ message: "Authentication verification failed." }),
  });
}
