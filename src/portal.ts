import { escapeHtml } from "./html";

const BRAND_SYMBOL = `<svg class="symbol" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 275.37 167.48" role="img" aria-label="RNP symbol"><title>RNP symbol</title><path fill="#ffdc4a" d="M95.79,83.73a95.44,95.44,0,0,1,31.82-71.27,83.73,83.73,0,1,0,0,142.54A95.44,95.44,0,0,1,95.79,83.73Z" transform="translate(0.08 0.01)"/><path fill="#1a7bec" d="M179.46,83.73A95.44,95.44,0,0,1,147.6,155a83.73,83.73,0,1,0,0-142.54A95.44,95.44,0,0,1,179.46,83.73Z" transform="translate(0.08 0.01)"/><path fill="#00dfb7" d="M167.49,83.73a83.57,83.57,0,0,0-29.87-64,83.59,83.59,0,0,0,0,128.09A83.57,83.57,0,0,0,167.49,83.73Z" transform="translate(0.08 0.01)"/></svg>`;

const BASE_CSS = `
@font-face{font-family:"IBM Plex Sans";font-style:normal;font-weight:400;font-display:swap;src:url("/fonts/ibm-plex-sans-latin-400-normal.woff2") format("woff2");}
@font-face{font-family:"IBM Plex Sans";font-style:normal;font-weight:500;font-display:swap;src:url("/fonts/ibm-plex-sans-latin-500-normal.woff2") format("woff2");}
@font-face{font-family:"IBM Plex Sans";font-style:normal;font-weight:600;font-display:swap;src:url("/fonts/ibm-plex-sans-latin-600-normal.woff2") format("woff2");}
@font-face{font-family:"IBM Plex Sans";font-style:normal;font-weight:700;font-display:swap;src:url("/fonts/ibm-plex-sans-latin-700-normal.woff2") format("woff2");}
@font-face{font-family:"IBM Plex Mono";font-style:normal;font-weight:400;font-display:swap;src:url("/fonts/ibm-plex-mono-latin-400-normal.woff2") format("woff2");}
@font-face{font-family:"IBM Plex Mono";font-style:normal;font-weight:500;font-display:swap;src:url("/fonts/ibm-plex-mono-latin-500-normal.woff2") format("woff2");}
:root{
  color-scheme:light dark;
  --brand:#1a7bec;--teal:#00dfb7;--gold:#ffdc4a;--navy:#14172b;
  --bg:#f8fbfe;--surface:#ffffff;--surface-dim:#eef4fa;--fg:#23273a;--muted:#4f5469;--faint:#5f6680;
  --line:#dfe8f2;--accent-ink:#0f5fc4;--code-bg:#14172b;--code-fg:#e8eaf2;
  --tint-blue:#e6f0fe;--tint-teal:#dcf8f0;--tint-gold:#fff4d6;
  --gradient:linear-gradient(135deg,#1a7bec 0%,#00c2c9 45%,#00dfb7 100%);
  --shadow:0 1px 2px rgb(26 60 120 / 0.05),0 8px 28px -10px rgb(26 60 120 / 0.12);
  --font-sans:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",sans-serif;
  --font-mono:"IBM Plex Mono",ui-monospace,"SF Mono",Menlo,monospace;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0b0e1a;--surface:#14172b;--surface-dim:#1b2040;--fg:#e8eaf2;--muted:#a8afc4;--faint:#8c93aa;
    --line:#28304a;--accent-ink:#8ab8ff;--code-bg:#080a14;--code-fg:#e8eaf2;
    --tint-blue:#14243d;--tint-teal:#112c2b;--tint-gold:#2c2715;
    --shadow:0 1px 2px rgb(0 0 0 / 0.2),0 10px 30px -12px rgb(0 0 0 / 0.5);
  }
}
*{box-sizing:border-box;}
html{scroll-behavior:smooth;}
body{margin:0;background:var(--bg);color:var(--fg);font-family:var(--font-sans);line-height:1.65;-webkit-font-smoothing:antialiased;}
a{color:var(--accent-ink);text-underline-offset:3px;}
a:hover{text-decoration-thickness:2px;}
code{font-family:var(--font-mono);font-size:.9em;background:var(--surface-dim);border:1px solid var(--line);border-radius:5px;padding:.12em .35em;overflow-wrap:anywhere;}
pre{font-family:var(--font-mono);font-size:.85rem;line-height:1.55;background:var(--code-bg);color:var(--code-fg);border-radius:12px;padding:1rem 1.15rem;overflow-x:auto;border:1px solid rgb(255 255 255 / 0.08);}
pre code{background:none;border:0;padding:0;color:inherit;}
.wrap{max-width:960px;margin:0 auto;padding:0 1.25rem;}
header.site{border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--surface) 88%,transparent);backdrop-filter:saturate(140%) blur(8px);position:sticky;top:0;z-index:10;}
header.site .wrap{display:flex;align-items:center;justify-content:space-between;gap:1rem;min-height:64px;}
.brand{display:flex;align-items:center;gap:.65rem;text-decoration:none;color:var(--fg);font-weight:600;letter-spacing:-.01em;}
.symbol{height:32px;width:auto;display:block;}
nav.top{display:flex;align-items:center;gap:1.1rem;font-size:.925rem;}
nav.top a{color:var(--muted);text-decoration:none;font-weight:500;}
nav.top a:hover{color:var(--accent-ink);}
main{padding:3rem 0 4rem;}
.hero{display:grid;gap:1.2rem;margin-bottom:2.4rem;}
.eyebrow{display:inline-flex;align-items:center;gap:.5rem;font-size:.78rem;font-weight:600;letter-spacing:.09em;text-transform:uppercase;color:var(--accent-ink);}
.eyebrow::before{content:"";width:22px;height:3px;border-radius:2px;background:var(--gradient);}
h1{font-size:clamp(2rem,5vw,3rem);line-height:1.1;letter-spacing:-.03em;margin:0;}
.lede{font-size:1.125rem;color:var(--muted);max-width:46rem;margin:0;}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));margin:1.6rem 0 2.4rem;}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:1.25rem;box-shadow:var(--shadow);}
.card.blue{border-top:3px solid var(--brand);}
.card.teal{border-top:3px solid var(--teal);}
.card.gold{border-top:3px solid var(--gold);}
.card h2,.card h3{font-size:1.02rem;margin:0 0 .5rem;letter-spacing:-.01em;}
.card p{margin:0 0 .75rem;color:var(--muted);font-size:.94rem;}
.card p:last-child{margin-bottom:0;}
.card pre{margin:.65rem 0 0;font-size:.78rem;}
.card code{font-size:.82em;}
.section{margin:2.4rem 0;}
.section h2{font-size:1.35rem;letter-spacing:-.02em;margin:0 0 .65rem;}
.section p{color:var(--muted);max-width:48rem;margin:0 0 .9rem;}
.note{background:var(--tint-blue);border:1px solid var(--line);border-left:4px solid var(--brand);border-radius:10px;padding:.9rem 1.1rem;font-size:.93rem;color:var(--fg);}
.note strong{font-weight:600;}
.badge-row{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:1rem;}
.badge{font-size:.78rem;font-weight:600;border-radius:999px;padding:.25rem .65rem;border:1px solid var(--line);background:var(--surface);color:var(--muted);}
.badge.blue{background:var(--tint-blue);color:var(--accent-ink);border-color:transparent;}
.badge.teal{background:var(--tint-teal);border-color:transparent;}
.badge.gold{background:var(--tint-gold);border-color:transparent;}
footer.site{border-top:1px solid var(--line);padding:1.5rem 0;color:var(--faint);font-size:.86rem;}
footer.site .wrap{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.75rem;}
footer.site a{color:var(--faint);}
table{width:100%;border-collapse:collapse;font-size:.9rem;margin:1rem 0;}
th,td{text-align:left;padding:.55rem .65rem;border-bottom:1px solid var(--line);vertical-align:top;}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;color:var(--faint);}
td code{white-space:nowrap;}
.doc h2{font-size:1.3rem;margin:2rem 0 .6rem;}
.doc h3{font-size:1.05rem;margin:1.4rem 0 .4rem;}
.doc ul{padding-left:1.25rem;color:var(--muted);}
.doc li{margin:.35rem 0;}
.doc p{color:var(--muted);max-width:52rem;}
@media (max-width:560px){nav.top{gap:.75rem;font-size:.85rem;}main{padding-top:2rem;}}
`;

function layout(options: {
  serviceName: string;
  title: string;
  description: string;
  body: string;
}): string {
  const service = escapeHtml(options.serviceName);
  const title = escapeHtml(options.title);
  const description = escapeHtml(options.description);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<style>${BASE_CSS}</style>
</head>
<body>
<header class="site">
  <div class="wrap">
    <a class="brand" href="/">${BRAND_SYMBOL}<span>${service}</span></a>
    <nav class="top" aria-label="Primary">
      <a href="/">Home</a>
      <a href="/docs">Docs</a>
      <a href="/api/health">Health</a>
    </nav>
  </div>
</header>
<main>
  <div class="wrap">${options.body}</div>
</main>
<footer class="site">
  <div class="wrap">
    <span>${service}</span>
    <span><a href="/docs">Documentation</a> &middot; <a href="/api/health">Service status</a></span>
  </div>
</footer>
</body>
</html>
`;
}

export function renderPortal(serviceName: string): string {
  const service = escapeHtml(serviceName);
  const body = `
<section class="hero">
  <span class="eyebrow">OpenPGP Web Key Directory</span>
  <h1>Publish and discover OpenPGP keys over HTTPS.</h1>
  <p class="lede">${service} serves OpenPGP public keys for email domains using the Web Key Directory (WKD) protocol, so mail clients can find a recipient's key directly from the domain that issues their address.</p>
  <div class="badge-row">
    <span class="badge blue">Advanced method</span>
    <span class="badge teal">Direct method</span>
    <span class="badge gold">Binary OpenPGP keys</span>
  </div>
</section>

<section class="section" aria-labelledby="methods">
  <h2 id="methods">How lookups work</h2>
  <p>WKD maps a local-part to a fixed 32-character identifier by ASCII-lowercasing the local-part, hashing its UTF-8 bytes with SHA-1, and encoding the digest with z-base-32. The domain is carried separately in the URL.</p>
  <div class="grid">
    <article class="card blue">
      <h3>Advanced method</h3>
      <p>Uses the dedicated <code>openpgpkey</code> subdomain for each hosted domain.</p>
      <pre><code>https://openpgpkey.&lt;domain&gt;/.well-known/openpgpkey/&lt;domain&gt;/hu/&lt;hash&gt;?l=&lt;local-part&gt;</code></pre>
    </article>
    <article class="card teal">
      <h3>Direct method</h3>
      <p>Serves keys from the mail domain itself without a separate subdomain.</p>
      <pre><code>https://&lt;domain&gt;/.well-known/openpgpkey/hu/&lt;hash&gt;?l=&lt;local-part&gt;</code></pre>
    </article>
    <article class="card gold">
      <h3>Policy file</h3>
      <p>A text policy file is required for both methods and is served alongside the key directory.</p>
      <pre><code>/.well-known/openpgpkey/&lt;domain&gt;/policy
/.well-known/openpgpkey/policy</code></pre>
    </article>
  </div>
</section>

<section class="section" aria-labelledby="response">
  <h2 id="response">Responses</h2>
  <p>Lookups support HTTP GET and HEAD. Keys are returned as binary OpenPGP data with <code>application/octet-stream</code>, never ASCII armor. Responses include an ETag for conditional requests and conservative cache headers. Unknown addresses and mismatched <code>l</code> values return the same privacy-preserving 404 response.</p>
  <div class="note"><strong>Privacy:</strong> the service does not log local-parts or query strings. SHA-1 is used only to build the lookup identifier, not to conceal addresses.</div>
</section>

<section class="section" aria-labelledby="admins">
  <h2 id="admins">Publishing keys</h2>
  <p>Domain administrators prove control of a domain by publishing a DNS TXT record with a per-domain token, then publish or revoke keys through an authenticated API. A key is accepted only when one of its User IDs contains the exact <code>local-part@domain</code> address being published.</p>
  <div class="grid">
    <article class="card">
      <h3>1. Verify the domain</h3>
      <p>Request a challenge and add the expected TXT record at <code>_openpgpkey.&lt;domain&gt;</code>.</p>
      <pre><code>rnp-wkd=&lt;verification-token&gt;</code></pre>
    </article>
    <article class="card">
      <h3>2. Publish a key</h3>
      <p>Submit an ASCII-armored OpenPGP public key and the local-parts it covers over the authenticated publishing API.</p>
    </article>
    <article class="card">
      <h3>3. Revoke or rotate</h3>
      <p>Publishing a newer key rotates the active mapping for a local-part. Removing an entry makes subsequent lookups return 404.</p>
    </article>
  </div>
  <p>See the <a href="/docs">documentation</a> for the API reference and deployment guide. Service health is available at <a href="/api/health">/api/health</a>.</p>
</section>
`;
  return layout({
    serviceName,
    title: `${serviceName} | Web Key Directory`,
    description: `${serviceName} publishes OpenPGP public keys for email domains using the Web Key Directory (WKD) protocol.`,
    body,
  });
}

export function renderDocs(serviceName: string): string {
  const body = `
<article class="doc">
  <span class="eyebrow">Documentation</span>
  <h1>${escapeHtml(serviceName)} documentation</h1>
  <p class="lede">Reference for the WKD lookup endpoints, the domain verification workflow, and the publishing API.</p>

  <h2>Lookup endpoints</h2>
  <p>Lookups accept HTTP GET and HEAD. A <code>HEAD</code> request returns the same status and headers as <code>GET</code> without a body.</p>
  <table>
    <thead><tr><th>Method</th><th>Path</th><th>Purpose</th></tr></thead>
    <tbody>
      <tr><td>GET / HEAD</td><td><code>/.well-known/openpgpkey/&lt;domain&gt;/hu/&lt;hash&gt;?l=&lt;local-part&gt;</code></td><td>Advanced lookup on <code>openpgpkey.&lt;domain&gt;</code></td></tr>
      <tr><td>GET / HEAD</td><td><code>/.well-known/openpgpkey/hu/&lt;hash&gt;?l=&lt;local-part&gt;</code></td><td>Direct lookup on <code>&lt;domain&gt;</code></td></tr>
      <tr><td>GET / HEAD</td><td><code>/.well-known/openpgpkey/&lt;domain&gt;/policy</code></td><td>Advanced policy file</td></tr>
      <tr><td>GET / HEAD</td><td><code>/.well-known/openpgpkey/policy</code></td><td>Direct policy file</td></tr>
    </tbody>
  </table>
  <ul>
    <li>Hash: SHA-1 of the UTF-8 local-part after lowercasing ASCII A-Z only, encoded with z-base-32 (32 characters).</li>
    <li>Key responses use <code>Content-Type: application/octet-stream</code> and contain the binary OpenPGP key, never ASCII armor.</li>
    <li>Key <code>ETag</code> values are derived from the stored bytes, so a revocation or update invalidates cached copies; <code>If-None-Match</code> returns <code>304 Not Modified</code> when unchanged.</li>
    <li>An <code>l</code> query value that does not hash to the path identifier returns the same 404 as an unknown address.</li>
    <li>Policy files are <code>text/plain</code>; the default policy contains comment lines only.</li>
  </ul>

  <h2>Domain verification and publishing API</h2>
  <p>All <code>/api/domains</code> endpoints require an operator bearer token supplied as <code>Authorization: Bearer &lt;token&gt;</code>. The remaining endpoints accept and return JSON.</p>
  <h3>Create or retrieve a domain challenge</h3>
  <pre><code>POST /api/domains
Content-Type: application/json

{"domain":"example.org"}</code></pre>
  <p>The response includes a <code>verification_token</code>, the TXT record name <code>_openpgpkey.example.org</code>, and the expected value <code>rnp-wkd=&lt;token&gt;</code>. Calling it again for the same domain is idempotent and returns the same token to the authenticated operator. The DNS lookup uses the configured HTTPS DNS-over-HTTPS resolver with a 5-second timeout, no redirects, and a 64 KiB response cap.</p>
  <h3>Verify domain ownership</h3>
  <pre><code>POST /api/domains/example.org/verify</code></pre>
  <p>The service performs a DNS TXT lookup through the configured DNS-over-HTTPS resolver and marks the domain verified when a matching record is found.</p>
  <h3>Publish, rotate, or update keys</h3>
  <pre><code>PUT /api/domains/example.org/keys
Content-Type: application/json

{"localparts":["alice"],"key":"-----BEGIN PGP PUBLIC KEY BLOCK-----\\n..."}</code></pre>
  <p>The key must be an ASCII-armored OpenPGP public key with a User ID containing <code>alice@example.org</code> (case-insensitive). Publishing a different key for an existing local-part makes the new key active and keeps the old entry inactive. Secret-key packets are rejected; key material is validated per algorithm, including exact post-quantum material lengths (RFC 9980 code points 30-36 and draft-ietf-openpgp-nist-bp-comp code points 37-44); keys are capped at 1 MiB with at most 20 User IDs of 1024 bytes each; and a fingerprint already used by another domain cannot be changed to different bytes (<code>409 key_conflict</code>).</p>
  <h3>Revoke a published entry</h3>
  <pre><code>DELETE /api/domains/example.org/keys
Content-Type: application/json

{"localparts":["alice"]}</code></pre>
  <p>Revoked entries stop appearing in lookups and return 404 afterwards.</p>
  <h3>Inspect state</h3>
  <ul>
    <li><code>GET /api/domains</code> lists domains with verification state and active entry counts.</li>
    <li><code>GET /api/domains/&lt;domain&gt;/keys</code> lists key metadata and local-part entries, never key material.</li>
    <li><code>GET /api/health</code> is public and returns <code>{"status":"ok","service":...}</code>.</li>
  </ul>

  <h2>Deployment summary</h2>
  <p>This service is a Cloudflare Worker backed by D1. Operators create their own D1 database, apply the committed migrations, set an <code>OPS_TOKEN</code> secret, and deploy with their own Wrangler configuration. Use <code>npm run instance:new -- &lt;name&gt;</code> to generate a ready instance directory, or copy <code>wrangler.example.toml</code> and follow <code>docs/deploy.md</code> in the repository. For the advanced method, route <code>openpgpkey.&lt;domain&gt;</code> to the Worker; for the direct method, route <code>&lt;domain&gt;/.well-known/openpgpkey/*</code> to the Worker.</p>

  <h2>Privacy and security</h2>
  <ul>
    <li>Request local-parts and query strings are not logged.</li>
    <li>Administrative endpoints fail closed when <code>OPS_TOKEN</code> is unset. One operator token governs all hosted domains on an instance; run separate instances for separate trust domains.</li>
    <li>Secret key packets and armor blocks are rejected during validation; packet framing, classical and post-quantum algorithm-specific key material, and User ID limits are enforced. Key metadata reports <code>algorithm_name</code> and <code>algorithm_source</code>, with draft code points marked <code>draft-ietf-openpgp-nist-bp-comp</code>.</li>
    <li>Every response sends HSTS and <code>Referrer-Policy: no-referrer</code>; serve the Worker over HTTPS only.</li>
    <li>Domain verification persists once completed; there is no API to unverify or delete a domain.</li>
    <li>All SQL uses parameterized statements and the storage module is the only code that knows SQL.</li>
  </ul>
</article>
`;
  return layout({
    serviceName,
    title: `${serviceName} | Documentation`,
    description: `Documentation for ${serviceName}, a reusable Web Key Directory service.`,
    body,
  });
}
