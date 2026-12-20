# Contributing

Contributions to the WKD service are welcome. This repository is a TypeScript
Cloudflare Worker with a pure protocol kernel, a D1 storage module, and tests
that exercise the real application against real SQL migrations.

## Before you start

- Open an issue to discuss larger changes before opening a pull request.
- Keep changes focused and avoid unrelated cleanup.
- Never commit secrets, real `OPS_TOKEN` values, Cloudflare account IDs, real
  `database_id` values, or operator-specific domain names. `wrangler.toml`,
  `.dev.vars`, and `instances/` are gitignored.
- Do not add runtime dependencies unless they are clearly necessary; the
  protocol kernel and OpenPGP parser are deliberately dependency-free.

## Development workflow

```sh
npm ci
npm run typecheck
npm test
npm run build
```

All three gates must pass before a change is ready for review. `npm run build`
is a `wrangler deploy --dry-run` using `wrangler.example.toml` and must work
without Cloudflare credentials.

Useful additional commands:

```sh
npm run dev                 # local Worker development
npm run migrate:local       # apply migrations to local D1
npm run migrate:remote      # apply migrations to remote D1 (needs wrangler.toml)
npm run instance:new -- dev # generate a local instance scaffold
```

## Architecture rules

- **Pure protocol kernel**: `src/kernel/wkd.ts`, `src/kernel/openpgp.ts`, and
  `src/kernel/sha1.ts` must remain free of I/O, environment access, and SQL.
- **Thin Worker entrypoint**: `src/index.ts` only adapts the Worker fetch
  signature to `createApp`.
- **Single SQL owner**: `src/store/store.ts` is the only TypeScript module that
  contains SQL. Every statement is parameterized; never interpolate user input.
- **Store seam**: `src/store/d1.ts` defines the minimal D1-shaped interface so
  production uses D1 and tests use a thin `node:sqlite` adapter.
- **Testing**: drive the real application through `app.fetch` with the real
  migration files loaded from `migrations/`. Do not mock the SQL layer or the
  protocol kernel. Inject only external boundaries (DNS lookup, optional
  email, clocks).
- **Privacy**: never log local-parts, query strings, bearer tokens, or secrets.
  WKD error responses for unknown, malformed, and mismatched requests must
  remain indistinguishable.
- **Configuration**: read operator settings from the Worker environment; do not
  compile in domains, account identifiers, or secrets.
- **HTML**: escape every dynamic value embedded in HTML.

## Adding a migration

Create a new numbered file under `migrations/` (for example
`0002_description.sql`). Migrations are applied in filename order by Wrangler
and by the test rig. Keep them additive and idempotent where practical, and
update the store layer and tests together.

## Code style

- TypeScript strict mode with `noUncheckedIndexedAccess`; prefer explicit
  types at module boundaries.
- Keep modules small and focused; name things after protocol and domain
  concepts.
- No emojis in code, docs, commits, or issues.
- Write tests for every behavioral change, including failure paths.

## Documentation

Update `README.md` and `docs/deploy.md` when changing configuration, API
behavior, deployment steps, or security posture. The portal and `/docs` page
in `src/portal.ts` should stay consistent with the API reference.

## License

By contributing, you agree that your contributions are licensed under the
BSD-2-Clause license in [LICENSE](LICENSE).
