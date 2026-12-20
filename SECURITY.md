# Security policy

This document describes how to report security vulnerabilities in the WKD
service and summarizes the security posture of the implementation.

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report
suspected vulnerabilities privately through either of the following channels:

- Use the GitHub private vulnerability reporting feature on this repository,
  available under the Security tab.
- Send an email to the maintainers at security@rnpgp.org.

Please include a description of the issue, the affected version or commit, and
a minimal reproduction where possible. Avoid including real secrets or
personal data.

## Supported versions

Security fixes are applied to the `main` branch. Operators deploying from
older commits should update to the latest `main` and re-run `npm ci`,
`npm run typecheck`, `npm test`, and `npm run build` before deploying.

## Security posture

- **Admin authentication**: all `/api/domains*` endpoints require a bearer
  token matching `OPS_TOKEN` using constant-time comparison. If `OPS_TOKEN`
  is unset or empty, admin endpoints fail closed. `ALLOW_DEV_TOKENS` is a
  development-only escape hatch that accepts the fixed token `dev-token` only
  when `OPS_TOKEN` is unset and must never be enabled in production.
- **Domain verification**: keys can be published only for domains verified
  through a random DNS TXT challenge at `_openpgpkey.<domain>`. The resolver
  defaults to Cloudflare's DNS-over-HTTPS JSON endpoint and can be overridden
  with `DNS_RESOLVER_URL`.
- **Key validation**: published keys are parsed as OpenPGP public keys.
  Secret-key armor and secret-key packets (tags 5 and 7) are rejected anywhere
  in a key block. Packet framing, base64, optional CRC-24 checksums, and
  User ID UTF-8 are validated. Key size is limited to 1 MiB. Every requested
  local-part must match a User ID address `localpart@domain`
  (case-insensitive).
- **Lookup privacy**: request local-parts and query strings are not logged.
  Unknown addresses, malformed requests, mismatched `l` values, and mismatched
  domains return the same `404` response. SHA-1 in WKD is a deterministic
  mapping required by the protocol, not a confidentiality mechanism.
- **Storage**: all SQL is parameterized and confined to `src/store/store.ts`.
  Key material is stored as binary; metadata endpoints never return key
  material or verification tokens. Audit entries record hashed local-parts
  rather than raw addresses.
- **Portal/HTML**: dynamic values are HTML-escaped; responses set restrictive
  security headers including a Content-Security-Policy.
- **Secrets and configuration**: no account IDs, domains, or secrets are
  compiled into the repository. `wrangler.toml`, `.dev.vars`, and generated
  `instances/` directories are gitignored. Backups of D1 contain public key
  material and should still be protected as operational data.

## Out of scope

- Compromise of the operator's Cloudflare account, DNS zone, or `OPS_TOKEN`.
- Weaknesses inherent to the WKD protocol, such as the use of SHA-1 for
  local-part hashing or trust in DNS/TLS for domain control.
- Mailbox addresses or keys intentionally published by a verified domain
  administrator.
