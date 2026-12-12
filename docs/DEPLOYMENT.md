# Deployment

Pig IOC is a static site plus a set of static JSON files. GitHub Actions refresh
the dataset every six hours, publish it as a release asset, and deploy the site
to GitHub Pages.

```
crawl (.crawl-output) → build (public/data/v1 + .export-output)
    → verify + regression gate → release `ioc-data` (tar.gz)
    → deploy workflow downloads asset, verifies, builds, publishes Pages
```

## Repository layout (data side)

| Path | Committed? | Purpose |
| --- | --- | --- |
| `sources/**` | yes | source catalog (`redistribute`/licence flags) |
| `scripts/crawl/**` | yes | crawler (stage 1) |
| `scripts/lib/**`, `scripts/data/**`, `scripts/geo/**`, `scripts/serve.mjs` | yes | enrichment/build/verify tooling |
| `public/data/v1/**` | yes (seed) | offline/first-deploy dataset; CI keeps it deterministic |
| `.crawl-output/`, `.crawl-cache/`, `.geo-cache/`, `.export-output/` | no | local/CI working data (gitignored) |

## Local usage

```bash
npm ci

# optional: source credentials (never commit) — see .env.example
export ABUSECH_AUTH_KEY=...      # URLhaus/ThreatFox API exports

npm run sources:validate         # validate the YAML source catalog
npm run crawl                    # writes .crawl-output/{raw.ndjson,run.json,sources.json}
npm run crawl:gate               # source-health gate (used by CI before publishing)
npm run geo:update               # download+verify DB-IP Lite City/ASN into .geo-cache
npm run data:build               # public/data/v1 + .export-output (see warning below)
npm run data:verify              # strict artifact/export verification
npm run serve                    # http://127.0.0.1:8787 (static + /api/v1/query)

# committed seed dataset (no crawl required)
npm run data:seed
npm run data:verify -- --seed
```

`npm run data:build` defaults to writing the crawl dataset into the committed
seed directory (`public/data/v1`), which is what the sync workflow does. When
that happens locally the builder prints a warning: use `--out <dir>` for
experiments, and run `npm run data:seed` afterwards to restore the deterministic
committed seed.

`npm run data:build` flags: `--in`, `--out`, `--exports`, `--geo`, `--now`,
`--max-indicators`, `--per-source-max`, `--min-quality`, `--min-confidence`,
`--include-expired`, `--require-geo`, `--resolve-domains`, `--domain-limit`,
`--no-exports`, `--log-level`.
Run with `--help` for the full list.

## Committed seed dataset

`public/data/v1` is a small (<3 MiB), deterministic, representative dataset so
the site works offline, on first deploy and in forks that have not run a crawl.
It is built from:

* `scripts/data/seed-observations.json` — real `RawObservation` records frozen
  from redistribution-compatible feeds (abuse.ch CC0, CISA KEV public domain,
  malware-filter MIT, TweetFeed CC0, Tor exit list MIT) with attribution;
* `scripts/data/seed-sources.json` — catalog snapshot for those sources
  (licences/attribution/redistribution);
* `scripts/data/seed-geo.json` — frozen DB-IP Lite lookups for the seed IPs, so
  the seed rebuilds **without** the 130 MiB geo database and stays byte-identical
  in CI.

`npm run data:seed` writes the dataset without release exports. Refreshing the
seed (maintainers):

1. `npm run geo:update` (requires the current DB-IP month),
2. regenerate the fixture files from redistribution-compatible feeds (review the
   diff, keep the source list attributed),
3. `npm run data:seed`, `npm run data:verify -- --seed`,
4. commit `public/data/v1` + `scripts/data/seed-*` together. CI fails when the
   committed seed does not match a fresh build.

## GitHub Actions

### `ci.yml` (push/PR)

`npm ci` → `npm run typecheck` → `npm test` → `npm run sources:validate` →
`npm run data:seed` (must leave `public/data/v1` unchanged) →
`npm run data:verify -- --seed` → `npm run build` (only when the UI entry point
exists; otherwise a warning, so the pipeline can land before the UI).

### `sync-intel.yml` (cron `17 */6 * * *` + manual dispatch)

Dispatch inputs: `sources` (comma-separated ids), `limit` (per-source record
limit for smoke runs), `full` (bypass the HTTP cache). Steps:

1. `npm ci`, restore `.crawl-cache/` and `.geo-cache/` from Actions caches,
2. `npm run crawl` then `node scripts/crawl/gate-sources.mjs` (the source-health
   gate blocks mass failures, redistributable-source loss and empty crawls;
   per-source health table written to the job summary),
3. `npm run data:curated` (merge the cited historical overlay), then
   `npm run geo:update` (DB-IP current month, previous-month fallback),
4. `npm run data:build -- --require-geo --include-expired --max-indicators 220000 --per-source-max 250000`,
5. `npm run data:verify`,
6. regression gate vs the previous release `manifest.json`
   (`>20 % count drop`, disappeared types, redistribution/licence/attribution
   violations ⇒ abort),
7. tar `data/v1` + exports into `ioc-data.tar.gz` (+ `.sha256`, `manifest.json`),
8. create/update the `ioc-data` GitHub release with those assets,
9. upload the tar/sha256/manifest as a workflow artifact.

Optional secrets: `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `PHISHTANK_API_KEY`.
Sources whose credentials are missing are reported as `skipped` by the crawler
and never fail the gate. The source-health gate tolerates a few flaky endpoints
(max 5 failures / 20 % ratio by default) but blocks mass failures, empty crawls
and loss of more than two redistribution-enabled sources.

### `deploy.yml` (push main / dispatch / after Sync Intel succeeds)

Checks out the branch, `npm ci`, downloads the latest `ioc-data` release asset
(with SHA-256 check) and extracts `data/v1` into `public/data/v1`; falls back to
the committed seed with a `::warning::` when the release asset is unavailable.
Then `npm run data:verify -- --dir public/data/v1 --no-exports` (or
`--verify -- --seed` in fallback mode), `npm test`, `npm run build`, configure
Pages (`enablement: true`), upload `dist`, deploy with the `github-pages`
environment.

Repository variable `VITE_BASE` (e.g. `/` for a custom domain) is passed to the
Vite build. For forks: enable Pages with source "GitHub Actions", ensure Actions
have `contents: write` for the data release, and optionally add the crawl
credentials as secrets.

## Geo databases

`npm run geo:update` downloads
`https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz` and the ASN
equivalent into `.geo-cache/` (gitignored), verifies gzip + MMDB metadata +
sample lookups, and writes `metadata.json` (provider, CC BY 4.0 licence,
attribution, month, SHA-256, build epoch). The current month may not be
published yet, so the previous month is tried automatically.
`GEO_DB_CITY_URL` / `GEO_DB_ASN_URL` override the URLs (mirrors/air-gapped CI).
`--check` re-validates an existing cache. Missing databases degrade gracefully;
`--require-geo` fails the build. Cache the directory in CI (the sync workflow
does) to avoid re-downloading ~60 MiB per run.

## Data volume, rate limits and residual CI risks

* Feed volume after merge is capped per source (20 000) and globally
  (150 000); the published Pages payload scales linearly — lower
  `--max-indicators` in the workflow for a smaller footprint, or keep the seed
  for forks.
* Crawler request rate is governed per source by `rateLimitMs` in `sources/*.yaml`
  (default 1 s) with bounded source concurrency (4) and per-source timeouts.
  abuse.ch exports (URLhaus/ThreatFox) require an Auth-Key and are the most
  rate-sensitive endpoints; without the secret they are skipped.
* The workflow is scheduled every 6 h. GitHub may delay cron runs under load;
  `concurrency` prevents overlapping syncs. Workflow caches are best-effort —
  the crawler handles missing caches (full fetch) and geo falls back to the
  previous month.
* Rate-limit/outage risk: a widespread feed outage trips the source-health gate,
  so no release is published (by design). A partial outage where sources report
  `degraded` can still reduce counts; the regression gate aborts on a >20 %
  drop so a degraded dataset cannot silently replace a healthy release.
* Credential rotation: rotate the optional API keys as repository secrets;
  missing keys never leak into logs (the crawler redacts auth headers).
* Release asset size: exports add ~2× the static JSON size compressed; the
  verifier fails above 1 GiB and the builder warns above the static budget.
  GitHub release assets are capped at 2 GiB each.
* CI residual risks: Pages deployment from `workflow_run` requires the deploy
  workflow to exist on the default branch; if the `ioc-data` release is deleted
  the deploy falls back to the committed seed (site stays up, data frozen);
  Node version is pinned to 22 in all workflows.
* Attribution compliance is a release gate: published records must come from
  `redistribute: true` sources, geo attribution (DB-IP CC BY 4.0), share-alike attribution notices and the curated overlay provenance must be
  present, and each record carries per-source licence/attribution data.
