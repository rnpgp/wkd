# Deployment guide

This guide covers deploying the WKD service to your own Cloudflare account,
configuring DNS for the advanced and direct methods, hosting customer domains
with Cloudflare for SaaS, verifying domains, publishing keys, and operating
backups.

## Prerequisites

- Node.js 22.13 or newer (Node 24 recommended) and npm.
- A Cloudflare account with Workers enabled.
- Wrangler authenticated for your account (`npx wrangler login` or a
  `CLOUDFLARE_API_TOKEN` in your shell environment; never commit tokens).
- The domain or subdomain you will serve the portal on, and the mail domain(s)
  whose keys you will publish.

No account-specific identifiers are committed to the repository. The example
configuration uses a placeholder D1 `database_id` and works locally for
`npm run build` (deploy dry-run) without credentials.

## Option A: use the instance scaffold

`npm run instance:new -- <name>` creates `instances/<name>/` with:

- `wrangler.toml`: Worker name, D1 binding, migrations directory, assets, and
  `[vars]`.
- `README.md`: a deployment checklist with the exact commands for that name.
- `.dev.vars.example`: local development secrets template.

Names are 2-59 lowercase letters, digits, or hyphens so `<name>-wkd` fits the
63-character Worker name limit.

Follow the generated checklist. Instance directories are gitignored so
operator-specific IDs cannot be accidentally committed.

```sh
npm run instance:new -- acme
# edit instances/acme/wrangler.toml as described in instances/acme/README.md
```

The rest of this guide uses the root `wrangler.toml` workflow; the commands
are the same with `--config instances/<name>/wrangler.toml`.

## Option B: manual deployment

### 1. Prepare the configuration

```sh
cp wrangler.example.toml wrangler.toml
```

Edit `wrangler.toml`:

- `name`: your Worker name.
- `[[d1_databases]]`: set `database_name` and later `database_id`; keep
  `binding = "DB"` because the Worker expects `env.DB`.
- `[vars]`: set `SERVICE_NAME` and optionally `DNS_RESOLVER_URL` and
  `POLICY_TEXT`.
- `[assets]`: serves the portal fonts and brand assets from `public/`.
  `public/_headers` adds `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, HSTS, and immutable caching for fonts and
  short caching for brand assets. `public/fonts/OFL.txt` carries the IBM Plex
  SIL Open Font License.
- Optional email notifications: add an `EMAIL_FROM` variable and a
  `[[send_email]]` binding named `EMAIL` when you want publication/revocation
  notices. Notifications are best effort and never block the API.

`wrangler.toml` and `.dev.vars` are gitignored.

### 2. Create and migrate the D1 database

```sh
npx wrangler d1 create <db-name>
```

Copy the `database_id` from the output into `wrangler.toml`. Then apply the
committed migrations:

```sh
npx wrangler d1 migrations apply DB --remote --config wrangler.toml
```

For local development:

```sh
npx wrangler d1 migrations apply DB --local --config wrangler.toml
```

Migration `migrations/0001_init.sql` creates the `domains`, `keys`,
`wkd_entries`, and `audit_log` tables and indexes, including a partial unique
index that allows only one active entry per domain and local-part hash.

### 3. Configure secrets and variables

Set the admin bearer token. Admin APIs fail closed while it is unset:

```sh
openssl rand -hex 32 | npx wrangler secret put OPS_TOKEN --config wrangler.toml
```

For local development, create `.dev.vars` (gitignored):

```sh
cp instances/acme/.dev.vars.example .dev.vars 2>/dev/null || true
```

Set `OPS_TOKEN` and, only for local/testing use, optionally
`ALLOW_DEV_TOKENS=true` (which accepts the fixed development token
`dev-token` only when `OPS_TOKEN` is unset). Never enable `ALLOW_DEV_TOKENS`
in production.

Optional variables:

- `DNS_RESOLVER_URL`: DNS-over-HTTPS JSON endpoint used for TXT verification.
  Must be HTTPS (HTTP only for localhost development), no credentials in the
  URL, 5-second timeout, no redirects followed, 64 KiB response cap.
  Default: `https://cloudflare-dns.com/dns-query`.
- `POLICY_TEXT`: WKD policy file content. Comment lines and valid policy
  keywords are accepted; files are capped at 16 KiB and namespaced keywords
  must use valid dot-separated DNS labels with a non-empty suffix.
  `mailbox-only` is rejected because the service does not enforce mailbox-only
  User IDs.
- `EMAIL_FROM` with the `EMAIL` binding: best-effort mailbox notices, sent in
  parallel and never blocking the API response.

### 4. Validate and deploy

```sh
npm run typecheck
npm test
npm run build          # wrangler deploy --dry-run, no credentials required
npx wrangler deploy --config wrangler.toml
```

Note the Worker hostname printed by Wrangler (or attach a custom domain).
Verify:

```sh
curl -sS https://<worker-host>/api/health
# {"status":"ok","service":"..."}
```

The portal is available at `/` and documentation at `/docs`.

### Automated staging and production deployment

`.github/workflows/deploy.yml` verifies, builds, migrates and deploys the Worker.
It is disabled by default; enable it only after the staging and production
GitHub Environments exist.

1. Create GitHub Environments named `staging` and `production` in the
   repository. Add required reviewers to `production`.
2. In each environment, add secrets `CLOUDFLARE_API_TOKEN`,
   `CLOUDFLARE_ACCOUNT_ID`, and `WRANGLER_CONFIG`. `WRANGLER_CONFIG` is the
   complete Wrangler TOML for that environment (including its `database_id`,
   routes, and non-secret variables). Add environment variables `DEPLOY_URL`
   (for example `https://wkd-staging.example.org` or
   `https://wkd.example.org`) and optionally `D1_BINDING` (default `DB`).
3. At repository level, set the variable `CLOUDFLARE_DEPLOY_ENABLED` to `true`.

With the variable enabled, every push to `main` deploys `staging`. Production
deployments run only from `workflow_dispatch` with `environment=production`,
which requires the configured production approval. Both jobs record the D1
Time Travel bookmark before migrations, apply D1 migrations, deploy the
Worker, and check `/api/health`. If the smoke check fails, the workflow runs
`wrangler rollback --yes` and fails the run. Manual rollback remains available
with `npx wrangler rollback --config <config>` or D1 Time Travel bookmark
restore as described below.

## DNS setup

### Domain ownership verification (required before publishing)

Every mail domain must prove control with a TXT record:

1. Create the domain challenge:

   ```sh
   curl -sS -X POST https://<worker-host>/api/domains \
     -H "Authorization: Bearer $OPS_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"domain":"example.org"}'
   ```

2. Publish the returned `txt_value` (`rnp-wkd=<token>`) as a TXT record at
   `txt_name` (`_openpgpkey.example.org`):

   ```
   _openpgpkey.example.org. 300 IN TXT "rnp-wkd=<token>"
   ```

3. Verify the domain:

   ```sh
   curl -sS -X POST https://<worker-host>/api/domains/example.org/verify \
     -H "Authorization: Bearer $OPS_TOKEN"
   ```

The Worker queries `_openpgpkey.<domain>` TXT through `DNS_RESOLVER_URL`
(Cloudflare DoH JSON by default), decodes RDATA once, and matches the exact
`rnp-wkd=<verification_token>` value. A `400` means the record was missing,
the lookup failed/timed out, or the value did not match; wait for propagation
and retry. The challenge is idempotent: calling `POST /api/domains` again
returns the same token to the authenticated operator. Domain names are capped
at 241 characters so `_openpgpkey.<domain>` fits the DNS name limit.

### Serving the advanced method

For a mail domain `example.org`, clients look up keys at:

```
https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/<hash>?l=<local-part>
```

Point `openpgpkey.example.org` at the Worker:

- On Cloudflare, attach `openpgpkey.example.org` as a Worker custom domain, or
  create a proxied DNS record for `openpgpkey` and add a Worker route for
  `openpgpkey.example.org/*`.
- Make sure wildcard DNS on `*.example.org` does not capture
  `openpgpkey.example.org` if that subdomain is not meant to exist; an empty
  TXT record at `openpgpkey.example.org` is the WKD-recommended guard.

The Worker validates that the host is `openpgpkey.<domain>` and that the path
`<domain>` segment matches before serving a key.

### Serving the direct method

For a mail domain `example.org`, clients look up keys at:

```
https://example.org/.well-known/openpgpkey/hu/<hash>?l=<local-part>
```

Add a Worker route for:

```
example.org/.well-known/openpgpkey/*
```

The rest of `example.org` continues to be served by its existing origin. The
Worker validates the host and path and serves the key, policy (at
`/.well-known/openpgpkey/policy`), and privacy-safe 404 responses.

### Cloudflare for SaaS / customer domains

When hosting WKD for domains that are not zones in your Cloudflare account:

1. Enable Cloudflare for SaaS on a fallback origin in your account.
2. Add each customer mail domain as a custom hostname.
3. Create Worker routes or Worker custom domains that cover:
   - `openpgpkey.<customer-domain>/*` for the advanced method.
   - `<customer-domain>/.well-known/openpgpkey/*` for the direct method.
4. Instruct the customer to point the relevant hostnames at your SaaS
   endpoint and complete Cloudflare's custom-hostname ownership and TLS
   validation.
5. Separately complete the service's own `_openpgpkey.<customer-domain>` TXT
   verification before publishing keys for that domain. Hostname validation
   and the WKD domain challenge are independent controls.

Avoid wildcarding the customer's entire mail domain in a way that intercepts
regular mail or web traffic; route only the OpenPGP well-known path for the
direct method.

## Publishing, rotating, and revoking keys

Publish requires a verified domain and a key with a User ID matching every
requested local-part (case-insensitive):

```sh
KEY=$(cat alice-pub.asc)
jq -n --arg key "$KEY" '{localparts:["alice"], key:$key}' | \
  curl -sS -X PUT https://<worker-host>/api/domains/example.org/keys \
    -H "Authorization: Bearer $OPS_TOKEN" \
    -H "Content-Type: application/json" \
    --data-binary @-
```

The response contains key metadata and active entries. Publishing a different
key for the same local-part rotates the mapping; the previous entry is marked
inactive. Key blocks are validated structurally, including
algorithm-specific public key material, and limited to 20 User IDs of at most
1024 bytes each with no control characters, 10,000 packets, 4,096 partial-body
chunks, and 1 MiB total size. A fingerprint already used by another domain
cannot be given different key bytes (`409 key_conflict`); same-domain updates
that change bytes (such as adding a revocation signature) are allowed. Revoke
with:

```sh
curl -sS -X DELETE https://<worker-host>/api/domains/example.org/keys \
  -H "Authorization: Bearer $OPS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"localparts":["alice"]}'
```

Lookups for revoked entries return 404. Inspect state with
`GET /api/domains` and `GET /api/domains/example.org/keys`; these endpoints
return metadata only and never return key material or verification tokens.

### Revocation publication

Upload the updated transferable public key block containing the key revocation signature with the regular publish request (`PUT /api/domains/<domain>/keys`). The stored binary block includes the revocation signature and is returned unchanged by WKD lookups. Lookup ETags are derived from the stored key bytes (SHA-256), so clients holding the previous ETag receive the updated key instead of a 304. To stop publishing an address entirely, revoke its entry with `DELETE /api/domains/<domain>/keys`.

### Trust model

The instance is a single trust domain: `OPS_TOKEN` authorizes all admin
operations across every hosted domain, with no per-domain operator identity.
DNS TXT verification proves domain control at the time of verification; there
is no API to re-verify or delete a domain, so an operator that loses control of
a domain must remove its entries and the domain row directly in D1. Run
separate instances for unrelated organizations.

## Verification checklist

- `GET /api/health` returns `status: "ok"`.
- Portal `/` renders with fonts/brand assets from `[assets]`.
- `GET` and `HEAD` advanced and direct lookup URLs return
  `application/octet-stream`, an `ETag`, cache headers, HSTS,
  `Referrer-Policy: no-referrer`, COOP/CORP, and
  `X-Permitted-Cross-Domain-Policies: none`.
- `If-None-Match` returns `304`.
- Unknown addresses and mismatched `l` values return identical `404` bodies.
- Advanced and direct policy paths return `200 text/plain`.
- Revoking an entry makes subsequent lookups return `404`.
- Admin endpoints return `401` without a valid bearer token.
- No request logs contain local-parts or query strings.

## Backups and restore

D1 data includes domains, keys, active entries, and the audit log.

### Export

```sh
npx wrangler d1 export <db-name> --remote --output backup-$(date +%Y%m%d).sql \
  --config wrangler.toml
```

Store the export securely with normal backup retention. Exported SQL contains
key metadata and public key material; it does not contain `OPS_TOKEN`.

### Restore into a new database

```sh
npx wrangler d1 create <restored-db-name>
npx wrangler d1 execute <restored-db-name> --remote --file backup-<date>.sql
```

Update `database_id` in `wrangler.toml` to the restored database, redeploy, and
run the verification checklist. Test the restore against a local database first
where practical:

```sh
npx wrangler d1 execute <restored-db-name> --local --file backup-<date>.sql
```

### Time Travel

Cloudflare D1 supports point-in-time recovery (Time Travel) on eligible plans.
Use `npx wrangler d1 time-travel info <db-name>` to inspect bookmarks and
`npx wrangler d1 time-travel restore <db-name> --bookmark <bookmark>` to
restore. Check your plan's retention window before relying on it.

## Troubleshooting

- **401 on admin endpoints**: confirm `OPS_TOKEN` is set as a Worker secret and
  the request uses `Authorization: Bearer <token>`. In production,
  `ALLOW_DEV_TOKENS` should not be enabled.
- **Verify returns 400**: confirm the TXT record is exactly
  `rnp-wkd=<token>` at `_openpgpkey.<domain>`, wait for DNS propagation, and
  check that `DNS_RESOLVER_URL` is reachable from the Worker, uses HTTPS, and
  answers within 5 seconds without redirecting.
- **Publish returns 409 `key_conflict`**: the same fingerprint is already used
  by another domain with different key bytes. Use separate instances/keys per
  trust domain or publish identical bytes.
- **Lookup returns 404 for a published key**: confirm the domain is verified,
  the entry is active (`GET /api/domains/<domain>/keys`), and the URL uses the
  exact host/path shape for the advanced or direct method.
- **Advance method 404 on a direct-only deployment**: advanced lookups require
  the `openpgpkey.<domain>` hostname to route to the Worker.
- **Build fails locally**: `npm run build` uses `wrangler.example.toml` and
  needs no credentials; ensure `public/` and `migrations/` are present.
