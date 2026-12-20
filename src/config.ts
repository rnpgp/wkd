import type { D1DatabaseLike } from "./store/d1";

/** Optional Cloudflare Email Workers send binding. */
export interface EmailBindingLike {
  send(message: {
    from: string;
    to: string;
    subject: string;
    text?: string;
    html?: string;
  }): Promise<unknown>;
}

export interface Env {
  DB: D1DatabaseLike;
  OPS_TOKEN?: string;
  ALLOW_DEV_TOKENS?: string;
  DNS_RESOLVER_URL?: string;
  EMAIL?: EmailBindingLike;
  EMAIL_FROM?: string;
  POLICY_TEXT?: string;
  SERVICE_NAME?: string;
}

export const DEFAULT_SERVICE_NAME = "RNP Web Key Directory";
export const DEFAULT_DNS_RESOLVER_URL = "https://cloudflare-dns.com/dns-query";
export const DEV_TOKEN = "dev-token";

export function resolveServiceName(env: Env): string {
  const name = env.SERVICE_NAME?.trim();
  return name && name.length > 0 ? name : DEFAULT_SERVICE_NAME;
}

export function allowDevTokens(env: Env): boolean {
  const value = env.ALLOW_DEV_TOKENS?.trim().toLowerCase();
  return value === "1" || value === "true" || value === "yes";
}
