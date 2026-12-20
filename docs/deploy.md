# Deployment guide

This guide covers deploying the WKD service to your own Cloudflare account,
configuring DNS for the advanced and direct methods, hosting customer domains
with Cloudflare for SaaS, verifying domains, publishing keys, and operating
backups.

## Prerequisites

- Node.js 22 or newer (Node 24 recommended) and npm.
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
  Default: `https://cloudflare-dns.com/dns-query`.
- `POLICY_TEXT`: WKD policy file content. Comment lines and valid policy
  keywords are accepted. `mailbox-only` is rejected because the service does
  not enforce mailbox-only User IDs.
- `EMAIL_FROM` with the `EMAIL` binding: best-effort mailbox notices.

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
(Cloudflare DoH JSON by default) and matches the exact
`rnp-wkd=<verification_token>` value. A `400` means the record was missing or
did not match; wait for propagation and retry. The challenge is idempotent:
calling `POST /api/domains` again returns the same token.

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
inactive. Revoke with:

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

Upload the updated transferable public key block containing the key revocation signature with the regular publish request (`PUT /api/domains/<domain>/keys`). The stored binary block includes the revocation signature and is returned unchanged by WKD lookups. To stop publishing an address entirely, revoke its entry with `DELETE /api/domains/<domain>/keys`.

## Verification checklist

- `GET /api/health` returns `status: "ok"`.
- Portal `/` renders with fonts/brand assets from `[assets]`.
- `GET` and `HEAD` advanced and direct lookup URLs return
  `application/octet-stream`, an `ETag`, and cache headers.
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
  check that `DNS_RESOLVER_URL` is reachable from the Worker.
- **Lookup returns 404 for a published key**: confirm the domain is verified,
  the entry is active (`GET /api/domains/<domain>/keys`), and the URL uses the
  exact host/path shape for the advanced or direct method.
- **Advance method 404 on a direct-only deployment**: advanced lookups require
  the `openpgpkey.<domain>` hostname to route to the Worker.
- **Build fails locally**: `npm run build` uses `wrangler.example.toml` and
  needs no credentials; ensure `public/` and `migrations/` are present.
