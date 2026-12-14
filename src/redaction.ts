const SECRET_PATTERNS: ReadonlyArray<{ readonly pattern: RegExp; readonly replacement: string }> = [
  {
    pattern: /\/mcp\/[A-Fa-f0-9]{32,}/g,
    replacement: "/mcp/REDACTED_PATH_TOKEN",
  },
  // Query-string tokens and Colab runtime proxy tokens
  {
    pattern:
      /(colab-runtime-proxy-token|access_token|refresh_token|id_token|client_secret|api_key|apikey|auth_token|token)=([^&\s'"\\)\]}]+)/gi,
    replacement: "$1=REDACTED",
  },
  // JSON-encoded secret fields
  {
    pattern:
      /("(?:access_token|refresh_token|id_token|client_secret|proxy_token|token|authorization|api_key|broker_auth_token)"\s*:\s*")([^"]+)(")/gi,
    replacement: "$1REDACTED$3",
  },
  // Authorization headers
  {
    pattern: /(Authorization\s*:\s*Bearer\s+)([^\s'"\\]+)/gi,
    replacement: "$1REDACTED",
  },
  {
    pattern: /(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})/g,
    replacement: "$1REDACTED",
  },
  // Google OAuth2 access tokens and refresh tokens
  {
    pattern: /\bya29\.[A-Za-z0-9._-]{16,}\b/g,
    replacement: "REDACTED_GOOGLE_OAUTH_TOKEN",
  },
  {
    pattern: /\b1\/\/[A-Za-z0-9._-]{16,}\b/g,
    replacement: "REDACTED_GOOGLE_REFRESH_TOKEN",
  },
  // Colab runtime proxy URLs / hosts
  {
    pattern: /https?:\/\/[a-z0-9-]+\.prod\.colab\.googleusercontent\.com[^\s'"\\)]*/gi,
    replacement: "https://<redacted-colab-proxy>",
  },
  {
    pattern: /https?:\/\/colab\.research\.google\.com\/tun\/[^\s'"\\)]*/gi,
    replacement: "https://colab.research.google.com/tun/<redacted>",
  },
  // Common API keys
  {
    pattern: /\bAIza[0-9A-Za-z_-]{20,}\b/g,
    replacement: "REDACTED_API_KEY",
  },
  {
    pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g,
    replacement: "REDACTED_API_KEY",
  },
  {
    pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
    replacement: "REDACTED_GH_TOKEN",
  },
];

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function redactSecrets(input: string, extraSecrets: ReadonlyArray<string> = []): string {
  let out = input;
  for (const secret of extraSecrets) {
    const trimmed = secret.trim();
    if (trimmed.length >= 8) {
      out = out.replace(new RegExp(escapeRegex(trimmed), "g"), "REDACTED_BROKER_SECRET");
    }
  }
  for (const { pattern, replacement } of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function redactDeep<T>(value: T, extraSecrets: ReadonlyArray<string> = []): T {
  if (typeof value === "string") {
    return redactSecrets(value, extraSecrets) as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item, extraSecrets)) as unknown as T;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactDeep(v, extraSecrets);
    }
    return out as T;
  }
  return value;
}
