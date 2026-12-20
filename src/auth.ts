import type { Env } from "./config";
import { allowDevTokens, DEV_TOKEN } from "./config";

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Validate the admin bearer token. Fails closed when OPS_TOKEN is unset or
 * empty, except for the explicit opt-in ALLOW_DEV_TOKENS development mode.
 */
export function authenticate(request: Request, env: Env): boolean {
  const header = request.headers.get("Authorization");
  if (!header) return false;
  const match = /^Bearer[ \t]+(.+)$/i.exec(header);
  if (!match) return false;
  const token = match[1]!.trim();
  if (token.length === 0) return false;

  const opsToken = env.OPS_TOKEN;
  if (typeof opsToken === "string" && opsToken.length > 0) {
    return timingSafeEqualStrings(token, opsToken);
  }
  if (allowDevTokens(env)) {
    return timingSafeEqualStrings(token, DEV_TOKEN);
  }
  return false;
}
