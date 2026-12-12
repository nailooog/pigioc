# Pipeline methodology

How Pig IOC turns raw crawler observations into the published, scored dataset.
The formats are described in [`DATA-MODEL.md`](DATA-MODEL.md); this document is
the policy/quality story: what is filtered, how records are merged, classified,
scored, capped and verified, and where the approach has known limits.

Pipeline overview (`npm run data:build`, implementation in
`scripts/data/build.mjs`):

```
.crawl-output/raw.ndjson + sources.json + run.json
  → canonicalize & validate        (drop invalid, count reasons)
  → drop redistribution-disabled sources (record exclusions)
  → merge by type+value            (sources, timestamps, tags, related)
  → classify                       (categories, severity, family)
  → geo/ASN enrich IPs             (DB-IP Lite; optional bounded domain resolution)
  → confidence / quality / status  (TTL expiry, whitelist signals)
  → quality gates + per-source/global caps
  → artifacts + release exports + checksums
```

## Validation and noise filtering

Every observation is re-validated — crawler type hints are advisory only. A
value is canonicalized (`scripts/lib/canonical.mjs`) and then validated
(`scripts/lib/validate.mjs`); failures are dropped before merging so they never
influence corroboration. Reasons are aggregated in `meta.json.stats.dropReasons`
and the verifier independently rejects any published bogon/malformed value.

Key policies:

* **Reserved/bogon address space is never published.** This includes private
  ranges, loopback, link-local, CGNAT, multicast, documentation/benchmarking
  ranges, IPv6 ULA/link-local/multicast/documentation and IPv4-mapped
  addresses. Internal IPs may be useful for local analysis but are meaningless
  in a public feed.
* **Hostname noise is filtered.** File-extension lookalikes (`evil.exe`),
  reserved TLDs (`.local`, `.lan`, `.example`, `.arpa`, …), single labels,
  localhost names and version-like strings are dropped. IDN values are
  punycoded, not discarded (Cyrillic/phishing IDN data is a real threat signal).
* **Too-broad CIDRs are rejected** (IPv4 < /8, IPv6 < /16) because they convey
  no actionable specificity; CIDR host bits are masked so `1.2.3.4/24` becomes
  `1.2.3.0/24`.
* **Empty-payload hashes** (`md5("")` etc) are treated as extraction noise.
* **URLs must be http(s) with a valid public host**; credentials, fragments and
  default ports are stripped/removed by canonicalization.

### Benign infrastructure allowlist (deliberately tiny)

Curated entries (documented in `scripts/lib/validate.mjs`):

* Public DNS resolvers: `8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`,
  `149.112.112.112`, `208.67.222.222`, `208.67.220.220`, `114.114.114.114`,
  `223.5.5.5`, `119.29.29.29`, `180.76.76.76` and their IPv6 equivalents.
* OS/update/CDN and certificate infrastructure domains: `windowsupdate.com`,
  `microsoft.com`, `apple.com`, `google.com`, `googleapis.com`,
  `cloudflare.com`, `mozilla.org`, `akamai.com`, `cloudfront.net`,
  `amazonaws.com`, `github.com`, `letsencrypt.org`, `digicert.com`, …
* Reserved test domains (`example.com/.net/.org`).

These appear in threat-feed articles as *references* (e.g. a CERT advisory
linking to `msrc.microsoft.com`) far more often than as actual malicious
infrastructure. They are dropped unless the source supplied strong
indicator-specific evidence: `confidenceHint ≥ 80`, or an explicit malicious
category/tag (`c2`, `malware`, `phishing`, `botnet`, `ransomware`, `apt`,
`exploit`-only advisory tags deliberately do **not** count). Kept exceptions are
tagged `allowlist-conflict` so analysts can audit them. The list is
intentionally tiny — no broad CDN/Alexa-style allowlisting.

## Deduplication and merging

Observations are merged by canonical `type + value` (`scripts/lib/dedupe.mjs`):

* `sources` union, deduplicated by **source id + feed/article URL**; each entry
  keeps its own first/last seen and max confidence hint.
* `firstSeen` = minimum, `lastSeen` = maximum across evidence.
* `observations` = number of contributing sightings.
* `categories`, `tags`, `cves` unions (sorted, deduplicated).
* `family` = most frequent non-empty label (alphabetical tie-break).
* `related` = other canonical values from the same crawler record (same source,
  feed URL and observation timestamp), sorted, capped at 8. This captures
  article-level co-occurrence (e.g. a domain and its payload URL) without
  inventing blocklist-style relationships. Records larger than 32 indicators
  (typical for parsed blocklists) are ignored for related links so the merge
  stays O(n) — a 100k-record feed dump must not create pairwise co-occurrence
  data.
* Output ordering is deterministic (type rank, then value).

Cross-source corroboration is real evidence: an indicator seen by two
independent sources gets a confidence bonus and higher quality. Re-observations
from the same source/feed do not add corroboration credit (only the
observation counter and sighting window).

## Classification

Rules are data-driven configuration (`scripts/data/classification-rules.mjs`)
and applied in `scripts/lib/classify.mjs`:

1. **Source overrides** by stable source id (e.g. Feodo → `c2` + `botnet`,
   URLhaus → `malware-distribution`, CISA KEV → `exploit`, Tor exits → `tor`).
   Overridden categories come first and their severity acts as a floor.
2. **Keyword inference** over tags + context snippets + family + provided
   categories (ASCII keywords on word boundaries, CJK keywords as substrings).
   Rules cover `c2`, `ransomware`, `apt`, `malware`, `malware-distribution`,
   `phishing`, `botnet`, `exploit`, `bruteforce`, `scanner`, `spam`, `tor`,
   `proxy`, `suspicious` and `other`, in English and Chinese.
3. **Fallbacks**: unmatched records with any threat signal become
   `suspicious`; bare lists fall back to a source-category default
   (`open-ioc`/`cert` → `suspicious`, `government`/`vendor`/`community` →
   `other`).
4. **Severity** starts from the worst category
   (`ransomware`/`apt` critical; `c2`/`phishing`/`botnet`/`exploit`/`malware`
   high; distribution/bruteforce medium; low for scanner/spam/tor/proxy) and is
   escalated one step for phrases like "actively exploited", "in the wild",
   "zero-day", "在野利用".
5. **Family** uses the observation family label first, then a curated
   malware-family pattern list (LockBit, Emotet, QakBot, Cobalt Strike,
   Mirai, …).

## Scoring

Scores are deterministic integers 0-100.

### Confidence

```
base = mean(0.75 × sourceReliability + 0.25 × crawlerConfidenceHint)
confidence = 0.7 × base
           + corroborationBonus(sources)      # 1:0, 2:+9, 3:+14, 4:+18, 5+:+20
           + structuredBonus                  # structured feed +5 / article -6
           + recencyAdjustment               # ≤7d:+6, ≤30d:+3, ≤90d:0, ≤365d:-8, else -15
           clamp to [0, 100]
```

Source reliability (0-100) lives in `scripts/data/source-reliability.mjs`:
category seeds (`government` 92, `cert` 90, `vendor` 82, `research` 80,
`open-ioc` 72, `community` 58, `wechat` 52) plus per-source overrides
(e.g. CISA KEV 96, Feodo 88, ThreatFox 86, URLhaus 84). Formally structured
formats (txt/hosts/csv/json/stix/misp/api) get the structured bonus; RSS/HTML
article extraction is penalised because the IOC was pulled from prose.

### Quality

```
quality = validationStrength(type)          # cve 25, sha256 22, sha1 18, md5 16,
                                            # ip/domain/url 15, cidr 12
        + 0.30 × confidence
        + corroboration                      # min(15, (sources-1)×5 + 2 if >1)
        + categorySpecificity                # 1 specific category +5, 2+ +8
        + severityWeight                     # critical 10 … info 1
        + recency                            # ≤7d:10, ≤30d:7, ≤90d:4, ≤365d:1
        + geoPresence                        # IP with geo +8, resolved domain +4
        clamp to [0, 100]
```

Quality gates (configurable CLI flags): records below **quality 12** or
**confidence 5** are dropped; expired records are dropped unless
`--include-expired` (the sync workflow publishes them so historical/curated indicators remain queryable); whitelisted records are never published.

## Caps, priority and size budgets

Publishing everything would make the Pages payload and client shards
unreasonably large, so the builder applies deterministic caps
(`indicatorPriority` = quality desc, confidence desc, lastSeen desc, type rank,
value):

* **Per-source cap**: `min(--per-source-max, source.maxRecords)`, default
  `--per-source-max 20000`. The cap is applied by the record's primary
  (highest-priority) source; a source cannot dominate the dataset.
* **Global cap**: `--max-indicators`, default **150 000**. Lower it for
  forks/small deployments (e.g. `--max-indicators 30000`) to shrink the Pages
  payload; the committed seed uses 3 000.
* Default size budget: static dataset ≤ 900 MiB (verifier fails above it; seed
  ≤ 3 MiB). The builder warns when the budget is exceeded.
* Feed pages are 250 records and only non-empty lookup shards are written, so a
  client fetches one small shard/page per action.

## Geo enrichment

IPs are enriched with DB-IP Lite City + ASN (CC BY 4.0) from a local cache
(`.geo-cache/`, gitignored). Missing databases degrade gracefully (warnings,
no geo fields); `--require-geo` turns that into a hard failure — the sync
workflow uses it so a release never ships without geo data. Domain/URL records
are geo-enriched only with `--resolve-domains` (bounded: attempt cap + timeout,
A then AAAA, default off because DNS is not deterministic/reproducible for
huge datasets).

## Verification and release gating

`npm run data:verify` independently re-checks schemas, counts, bucket hashes,
bogon/malformed values, redistribution flags, geo attribution, lookup
roundtrips, feed completeness/duplicates/facets/order, checksums, size budget
and every export file (JSONL/CSV/STIX/MISP). Any mismatch exits non-zero.

The sync workflow additionally runs `scripts/data/gate.mjs`, comparing the new
dataset with the previously published `manifest.json`:

* aborts when the indicator count drops more than **20 %** (`--max-drop 0.2`),
* aborts when a previously published type disappears,
* aborts on redistribution/licence/attribution violations (including a missing
  DB-IP attribution),
* warns on unusually large growth (> 5×).

This means a partially failed crawl (e.g. a required feed outage) cannot replace
a healthy published dataset: the source-health gate (`npm run crawl:gate`, i.e.
`scripts/crawl/gate-sources.mjs`) blocks mass failures and redistributable-source
loss before the build, and the regression gate is a second line of defence.
(`--strict` remains available as a crawler development/smoke-run option, but it
is not what the sync workflow uses.)


## Curated research overlay

`data/curated/` is a small, cited overlay of historical indicator facts from
public threat reports. `scripts/data/apply-curated.mjs` merges it into the crawl
output before the build (idempotently), so entries pass through the same
validation, dedupe, scoring and geo pipeline. The source is pinned as
`priority: true` so the global publication cap cannot silently drop it, and its
old records are published as `expired` because the sync build uses
`--include-expired`. The compilation is CC0-1.0; the underlying facts are
attributed to the cited reports and no report prose is copied. The overlay is
transparent and removable.

## Limitations and known trade-offs

* **Static shards** mean no server-side aggregation or pagination beyond the
  published feed pages; the sync workflow builds with `--include-expired`, so historical records are available with an `expired` status and first/last-seen dates.
* **CVE indicators** are vulnerability identifiers extracted from exploited-
  vulnerability catalogues/advisories, not an exhaustive vulnerability
  database; see the CVE catalogues for authoritative metadata.
* **TTLs are heuristics.** 30/90/365 days reflect how long feeds typically keep
  showing infrastructure, not proof of activity; `--include-expired` exposes the
  historical view and the UI marks expired records.
* **Allowlisting is curated, not learned.** It targets a handful of resolvers
  and update/CDN hosts; it is not a general reputation system.
* **Domain geo resolution is opt-in and bounded**; with many domains the dataset
  simply carries fewer geo fields for those records.
* **Source reliability weights are opinionated seeds**, tuned from feed type and
  observed output quality; they are configuration and can be edited without
  touching the pipeline.
* **Cross-source family disagreement** resolves to the most frequent label; the
  original per-source context is not republished (only the indicator facts).
* **Attribution/licence compliance** depends on the source catalog being
  correct; redistribution-disabled sources are dropped mechanically, share-alike
  records retain their CC-BY-SA terms/attribution, and the
  gate/verifier enforce that published records only come from
  `redistribute: true` sources.
