# RNP Web Key Directory (WKD) service

A reusable, self-hosted [Web Key Directory](https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/)
service for publishing and discovering OpenPGP public keys over HTTPS. It runs
as a TypeScript Cloudflare Worker with D1 storage and is designed so any
operator can deploy it with their own Cloudflare account and mail domains.

The service implements the WKD lookup protocol (advanced and direct methods),
domain ownership verification through DNS TXT records, an authenticated
publishing API, and a small branded portal with documentation and health
endpoints. No account IDs, mail domains, or secrets are compiled into the code.

## Features

- Pure TypeScript WKD kernel: local-part normalization, SHA-1 and z-base-32
  hashing, advanced and direct URL parsing, strict host/path/domain validation,
  and policy-file validation.
- Pure TypeScript OpenPGP public-key parser: ASCII armor decoding with CRC-24
  verification, old and new packet headers, partial-body chunk limits, secret-key
  packet rejection, v4 and v6 fingerprint and key ID extraction, classical and
  post-quantum public key material validation (RFC 9980 code points 30-36 and
  draft-ietf-openpgp-nist-bp-comp code points 37-44, marked as draft), User
  ID/email extraction with linear-time scanning, limits of 20 User IDs and 1024
  bytes per User ID, and a 1 MiB size limit. Unknown algorithms remain accepted as
  opaque material.
- D1 storage with committed migrations for domains, keys, local-part entries,
  and an audit log. The store module is the only code that knows SQL.
- Admin API with fail-closed bearer authentication, DNS TXT domain
  verification through an injectable DNS-over-HTTPS resolver, key publishing,
  rotation, revocation, and metadata inspection.
- WKD responses return binary OpenPGP keys as `application/octet-stream` with
  `GET` and `HEAD`, content-derived ETag/`If-None-Match` 304 handling, cache
  headers, HSTS, `Referrer-Policy: no-referrer`, and privacy-safe 404 responses.
- Portal page at `/`, documentation at `/docs`, and public health at
  `/api/health`.
- Self-hosting kit: `wrangler.example.toml`, `npm run instance:new -- <name>`,
  deployment guide, backup/restore notes, and CI gates.

## Repository layout

```
src/
  kernel/            Pure protocol kernel (no I/O, no SQL)
    wkd.ts           Hashing, normalization, route/query/policy parsing
    openpgp.ts       ASCII armor and OpenPGP packet parsing/validation
    sha1.ts          Pure TypeScript SHA-1
  store/             The only module that knows SQL
    d1.ts            D1-shaped driver seam
    store.ts         Parameterized queries for domains, keys, entries, audit
  app.ts             Request router and API handlers (createApp)
  index.ts           Thin Cloudflare Worker entrypoint
  auth.ts            Bearer-token authentication (fail closed)
  dns.ts             DNS-over-HTTPS TXT resolver
  config.ts          Environment types and defaults
  portal.ts          Portal, documentation, and HTML layout
  email.ts           Optional mailbox notifications
  html.ts            HTML escaping
migrations/
  0001_init.sql      Domains, keys, local-part entries, audit log
test/                Vitest suites driving the real app and real migrations
scripts/
  instance-new.ts    `npm run instance:new -- <name>` scaffold generator
docs/
  deploy.md          Step-by-step deployment, DNS, SaaS, and backup guide
public/              Brand symbol/wordmark, IBM Plex web fonts (with SIL OFL
                     text in public/fonts/OFL.txt), and public/_headers
wrangler.example.toml
```

## Requirements

- Node.js 22.13 or newer (Node 24 is recommended; tests use the built-in
  `node:sqlite` module).
- npm.
- A Cloudflare account with Workers and D1 for deployment. A Cloudflare account
  is not required to run typecheck, tests, or the dry-run build.

## Development

```sh
npm ci
npm run typecheck
npm test
npm run build
```

- `npm run typecheck` runs TypeScript in strict mode.
- `npm test` runs Vitest. Tests use Node's built-in `node:sqlite` through a
  thin D1-compatible adapter, apply the committed migrations, and drive the
  real application through `app.fetch`.
- `npm run build` runs `wrangler deploy --dry-run` with
  `wrangler.example.toml`; it requires no Cloudflare credentials.
- `npm run dev` starts `wrangler dev` with `wrangler.example.toml`; run
  `npm run migrate:local` first to initialize the local D1 schema. To run with
  your own `wrangler.toml`, use `npx wrangler dev --config wrangler.toml`.
- `npm run instance:new -- <name>` emits an instance directory under
  `instances/<name>/` containing a Wrangler configuration, deployment checklist,
  and `.dev.vars.example`. Names are 2-59 lowercase letters, digits, or
  hyphens so `<name>-wkd` fits the 63-character Worker name limit.

## Quickstart deployment

The full guide is in [docs/deploy.md](docs/deploy.md). The short version:

1. Copy the example configuration and create a D1 database:

   ```sh
   cp wrangler.example.toml wrangler.toml
   npx wrangler d1 create <db-name>
   ```

   Put the printed `database_id` into `wrangler.toml` (in place of the
   placeholder) and adjust `database_name` and `name` as needed.

2. Apply the migrations:

   ```sh
   npx wrangler d1 migrations apply DB --remote --config wrangler.toml
   ```

3. Set the admin bearer token secret. Admin APIs fail closed until this secret
   exists:

   ```sh
   npx wrangler secret put OPS_TOKEN --config wrangler.toml
   ```

4. Review `[vars]` in `wrangler.toml` (`SERVICE_NAME`, optional
   `DNS_RESOLVER_URL`, optional `POLICY_TEXT`). Deploy:

   ```sh
   npx wrangler deploy --config wrangler.toml
   ```

5. Smoke test `https://<worker-host>/api/health` and configure DNS for the
   domains you host (see [DNS setup](#dns-setup)).

Alternatively, generate an instance directory with all wiring and a checklist:

```sh
npm run instance:new -- <name>
# then follow instances/<name>/README.md
```

## Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `DB` | Yes | D1 database binding used by the store layer. |
| `OPS_TOKEN` | Yes for admin APIs | Secret bearer token for `/api/domains*`. If unset or empty, all admin endpoints fail closed with 401. |
| `ALLOW_DEV_TOKENS` | No | Development/test only. When set to `true` or `1` and `OPS_TOKEN` is unset, accepts the fixed development token `dev-token`. Never enable in production. |
| `DNS_RESOLVER_URL` | No | DNS-over-HTTPS JSON resolver URL used for TXT verification. Must use HTTPS (HTTP is allowed only for localhost development) and may not contain credentials. Defaults to `https://cloudflare-dns.com/dns-query`. Requests time out after 5 seconds, do not follow redirects, and cap responses at 64 KiB. |
| `EMAIL` | No | Cloudflare `send_email` binding. When combined with `EMAIL_FROM`, sends best-effort notices to mailboxes on publish and revoke. |
| `EMAIL_FROM` | No | Sender address for optional mailbox notices. |
| `POLICY_TEXT` | No | WKD policy file contents. Must contain only valid policy keywords/lines. The default is a comment-only policy. `mailbox-only` is rejected because publishing does not enforce it. |
| `SERVICE_NAME` | No | Display and health service name. Defaults to `RNP Web Key Directory`. |

No secrets, account IDs, or mail domains are embedded in the source or
configuration files. The placeholder `database_id` in `wrangler.example.toml`
must be replaced before a real deployment.

## WKD protocol behavior

### Local-part hashing

1. Take the local-part of the mail address as UTF-8.
2. Lowercase ASCII `A-Z` only; non-ASCII characters are unchanged.
3. Compute SHA-1 over the UTF-8 bytes.
4. Encode the 160-bit digest with z-base-32 using the RFC 6189 section 5.1.6
   alphabet (`ybndrfg8ejkmcpqxot1uwisza345h769`), producing 32 characters.

Example: `Joe.Doe@Example.ORG` hashes to
`iy9q119eutrkn8s1mk4r39qejnbu3n5q`.

### Lookup URLs

Advanced method (dedicated subdomain):

```
https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>?l=<local-part>
```

Direct method (on the mail domain itself):

```
https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<local-part>
```

The `l` query parameter is optional. When present it must be the unchanged
local-part with percent escaping; if its hash does not match the path hash,
the service returns the same 404 response as an unknown address. The service
does not treat `+` as a space. Request local-parts and query strings are never
logged.

### Responses

- `GET` and `HEAD` are supported for lookups and policy files. `HEAD` returns
  the same status and headers without a body.
- Key responses use `Content-Type: application/octet-stream` and contain the
  binary OpenPGP public key, never ASCII armor.
- Key responses include `ETag`, `Cache-Control: public, max-age=300`, and
  `Content-Length`. The ETag is derived from the stored key bytes (SHA-256), so
  a revocation or other byte update for the same fingerprint invalidates cached
  copies. `If-None-Match` returns `304 Not Modified` without a body.
- Every response includes `Strict-Transport-Security`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`, and
  `X-Permitted-Cross-Domain-Policies: none`; static assets are served with
  matching headers and immutable caching for fonts via `public/_headers`.
- Policy files are required for both methods and return `200 text/plain`:
  - Advanced: `https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/policy`
  - Direct: `https://<domain>/.well-known/openpgpkey/policy`
- The default policy contains comment lines only. Policy keywords are
  validated; unknown unnamespaced keywords, invalid values, malformed
  namespaced keywords (namespace must contain valid dot-separated DNS labels;
  the suffix must not be empty and must not start or end with punctuation),
  byte lengths over 16 KiB, and `mailbox-only` (not enforced) are rejected.
  Comment lines may be indented.
- Unknown hashes, malformed hashes, mismatched domains, invalid `l` values,
  and unknown addresses all return the same privacy-safe `404` response with
  `Cache-Control: no-store`.
- The service rejects secret-key packets (tags 5 and 7) anywhere in a key
  block, rejects trailing garbage and malformed packets, validates
  algorithm-specific public key material (RSA, DSA, ElGamal, ECDH, ECDSA,
  legacy EdDSA, X25519/X448/Ed25519/Ed448, ML-DSA composites, ML-KEM
  composites, and SLH-DSA-SHAKE), caps packet streams at 10,000 packets and
  4,096 partial-body chunks, rejects control characters in User IDs, and
  enforces a 1 MiB key size limit. Public post-quantum code points 30-36 are from
  RFC 9980; 37-44 are from draft-ietf-openpgp-nist-bp-comp and are reported as
  draft in metadata. Every key metadata response includes `algorithm_name` and
  `algorithm_source` (or `null` for classical and unknown algorithms). Domain names are capped at 241
  characters so `_openpgpkey.<domain>` stays within the 253-character DNS name
  limit.

### Publishing rules

Publishing a key for a local-part requires the key to contain a User ID with
the exact address `localpart@domain` (case-insensitive). Keys are stored as
binary material keyed by fingerprint. Publishing a different key for an
existing active local-part rotates the active mapping and leaves the previous
entry inactive; publishing the same key is idempotent. Revoking an entry makes
subsequent WKD lookups return 404.

Key blocks are limited to 20 User ID packets and 1024 bytes per User ID, with
no control characters. A key fingerprint may be shared by multiple domains,
but if it is already used by another domain, publishing different bytes for the
same fingerprint returns `409 key_conflict`; same-domain updates (such as
adding a revocation signature) remain allowed because otherwise one domain's
update would silently change another domain's served bytes.

### Trust model

An instance is a single trust domain: `OPS_TOKEN` authorizes every admin
operation for every hosted domain. There is no per-domain operator credential.
Domain verification by DNS TXT proves control of a name at the time of the
check and is not automatically re-checked or reversible through the API; an
operator who loses control of a domain must remove its entries and the domain
record from D1. Because there is only one operator role, `POST /api/domains`
is idempotent and returns the existing challenge token to that authenticated
operator. Run separate instances for unrelated organizations.

### Revocation publication

Publish a revoked or updated key by sending the updated ASCII-armored public-key block (including the revocation signature) to the existing publish endpoint. The key block is stored and served unchanged, so WKD clients receive the revocation signature with the key. Removing an address from the directory with `DELETE /api/domains/<domain>/keys` makes lookups return 404.

## DNS setup

Domain ownership is verified by a TXT record at `_openpgpkey.<domain>`:

```
_openpgpkey.<domain> TXT "rnp-wkd=<verification-token>"
```

`POST /api/domains` returns the token and expected record. Add the record,
wait for DNS propagation, then call `POST /api/domains/<domain>/verify`. The
service resolves the TXT record through the configured DNS-over-HTTPS JSON
resolver, decodes the DNS TXT character-strings exactly once, and compares the
full `rnp-wkd=<token>` value.

For serving keys:

- **Advanced method**: point `openpgpkey.<domain>` at the Worker. This can be
  a Cloudflare custom domain on the Worker, or a DNS record for
  `openpgpkey.<domain>` plus a Worker route. A wildcard DNS setup for
  `<domain>` must not shadow `openpgpkey.<domain>`; an empty TXT record at the
  subdomain is a common guard if the subdomain does not exist.
- **Direct method**: route `<domain>/.well-known/openpgpkey/*` to the Worker
  using a Worker route or a custom hostname. The rest of the domain can
  continue to serve mail or web traffic from its existing origin.

### Cloudflare for SaaS / custom hostnames

To host WKD for customer domains that are not zones in your own Cloudflare
account:

1. Configure Cloudflare for SaaS on a fallback origin and add each customer
   mail domain as a custom hostname.
2. Route `openpgpkey.<customer-domain>` and/or `<customer-domain>` (at least
   `/.well-known/openpgpkey/*`) to this Worker.
3. Have the customer point DNS for those hostnames at the SaaS endpoint and
   complete Cloudflare's custom-hostname ownership/TLS validation.
4. Use the service's own `_openpgpkey.<domain>` TXT challenge to verify control
   of the mail domain before publishing keys.

The domain verification TXT record at `_openpgpkey.<domain>` is independent of
the TLS custom-hostname validation.

## API reference

All admin endpoints require `Authorization: Bearer <OPS_TOKEN>` and return
JSON. Errors use `{"error":"code","message":"..."}` with appropriate status
codes. Request bodies have size limits and input length limits.

### Public endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Returns `{"status":"ok","service":"<SERVICE_NAME>"}`. |
| `GET` | `/` | Portal HTML page. |
| `GET` | `/docs` | Documentation HTML page. |

### Admin endpoints

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/api/domains` | Create or return a domain challenge. Body: `{"domain":"example.org"}`. Returns `201` on creation, `200` when idempotent, including `verification_token`, `txt_name`, `txt_value`, and a `verification` object. |
| `POST` | `/api/domains/:domain/verify` | Look up `_openpgpkey.<domain>` TXT records and mark the domain verified. Returns `400` on DNS failure or mismatch, `404` for unknown domains. |
| `PUT` | `/api/domains/:domain/keys` | Publish, rotate, or update a key. Body: `{"localparts":["alice"],"key":"<ASCII-armored public key>"}`. Requires a verified domain, valid public key, and matching User ID for every local-part. Returns key metadata and entries. |
| `DELETE` | `/api/domains/:domain/keys` | Revoke active entries. Body: `{"localparts":["alice"]}`. Returns revoked local-parts and entry metadata. |
| `GET` | `/api/domains` | List domains with verification state and active entry counts. Verification tokens are not returned. |
| `GET` | `/api/domains/:domain/keys` | List key metadata and local-part entries for a domain. Key material is never returned. |

Example flow:

```sh
BASE=https://<worker-host>
export OPS_TOKEN='<token>'

# 1. Create the domain challenge
curl -sS -X POST "$BASE/api/domains" \
  -H "Authorization: Bearer $OPS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.org"}'

# 2. Add the returned TXT value at _openpgpkey.example.org, then verify
curl -sS -X POST "$BASE/api/domains/example.org/verify" \
  -H "Authorization: Bearer $OPS_TOKEN"

# 3. Publish a key
curl -sS -X PUT "$BASE/api/domains/example.org/keys" \
  -H "Authorization: Bearer $OPS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -n --arg key "$(cat alice-pub.asc)" \
        '{localparts:["alice"], key:$key}')"

# 4. Revoke the entry
curl -sS -X DELETE "$BASE/api/domains/example.org/keys" \
  -H "Authorization: Bearer $OPS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"localparts":["alice"]}'
```

## Backups and restore

Back up D1 before migrations or bulk changes:

```sh
npx wrangler d1 export <db-name> --remote --output backup-$(date +%Y%m%d).sql
```

Restore by creating a fresh D1 database, importing the dump, and updating the
database binding in `wrangler.toml`:

```sh
npx wrangler d1 create <new-db-name>
npx wrangler d1 execute <new-db-name> --remote --file backup-<date>.sql
```

D1 also offers point-in-time recovery (Time Travel) on eligible plans; use
`wrangler d1 time-travel` to inspect or restore a bookmark. Test restores
against a local database (`--local`), and store backups with the same care as
the live database. See [docs/deploy.md](docs/deploy.md) for more detail.

## Security and privacy

- Admin endpoints fail closed when `OPS_TOKEN` is unset or wrong. Tokens are
  compared in constant time. `ALLOW_DEV_TOKENS` is for local development only.
  An instance has one operator role; see [Trust model](#trust-model).
- Request local-parts and query strings are never logged. Access responses for
  unknown, mismatched, and malformed WKD requests are identical.
- Published keys are validated structurally: secret-key armor and packets are
  rejected, packet framing and algorithm-specific key material (classical and
  post-quantum, including exact PQC material lengths) are checked, checksums are
  verified, User ID counts/sizes and control characters are limited, and key
  size is capped at 1 MiB.
- Domain control is proven through a random DNS TXT challenge before keys can
  be published. Verification and key operations are recorded in an audit log
  without raw local-parts.
- WKD hashing uses SHA-1 because the protocol specifies it; it maps addresses
  to fixed-length identifiers and is not intended to conceal local-parts.
- All SQL is parameterized and isolated in `src/store/store.ts`. Dynamic HTML
  values are escaped. Every response carries HSTS and `Referrer-Policy:
  no-referrer`; serve the Worker only over HTTPS.
- Never commit `.dev.vars`, `wrangler.toml` with real account IDs, or real
  tokens.

Report security issues as described in [SECURITY.md](SECURITY.md).

## License

BSD-2-Clause. See [LICENSE](LICENSE). Self-hosted IBM Plex fonts are licensed
under the SIL Open Font License; the license text is in
`public/fonts/OFL.txt`.
