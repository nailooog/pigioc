# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's
[security advisory](https://github.com/nailooog/pigioc/security/advisories/new)
feature. Please do not open a public issue for undisclosed vulnerabilities.
Include the affected component (crawler, data pipeline, static API, UI), a
reproduction and the impact. Reports are acknowledged within 72 hours.

## Threat model

Pig IOC is a static data publisher: no accounts, no user uploads, no server-side
request handling. The attack surface is:

- **Untrusted feed content.** Every crawled byte is treated as hostile input:
  bounded downloads, validated encodings, no HTML/scripting execution in the
  pipeline, strict JSON/YAML parsing, and IOC extraction that never publishes
  source HTML or article bodies.
- **Published data integrity.** The build validates schemas, bucket placement,
  counts, checksums, and only publishes sources that allow redistribution.
  Release gating prevents a failed or degraded crawl from overwriting a good
  dataset.
- **Static site/API supply chain.** The UI renders data as text (no
  `dangerouslySetInnerHTML`), only allows `https:` links, and makes no
  third-party runtime requests. Dependencies are pinned through the lockfile.
- **Secrets.** API keys for optional feeds (`ABUSECH_AUTH_KEY`, `OTX_API_KEY`,
  `PHISHTANK_API_KEY`) are supplied as GitHub Actions secrets and are never
  written to artifacts, logs, data files or the repository. `.gitignore`
  excludes `.env*`, credentials and local caches.

## Scope

- `scripts/` crawlers, enrichment and dataset builders
- `src/` static UI and client data access
- `.github/workflows/` automation
- Data accuracy issues should reference the upstream source; corrections are
  welcome as pull requests.

## Supported versions

The project is continuously deployed from `main`; only the current deployment is
supported.
