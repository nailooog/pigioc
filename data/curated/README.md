# Curated research overlay

This directory is a small, explicitly curated **historical IOC overlay** merged
into the published dataset by `scripts/data/apply-curated.mjs` (run by the
sync workflow after the crawl and before the build).

Why it exists: many public threat reports and vendor analyses are not
redistributable as bulk data, and free feeds usually drop historical IOCs after
a retention window. This overlay captures a small number of **facts**
(domain/IP indicators) from publicly published reports with a citation for each
record, so older campaign infrastructure remains queryable with honest
provenance. It is not a replacement for live feeds and is re-scored, validated
and geo-enriched by the same pipeline as every other observation.

Rules:

- facts only — no report text, no article bodies, no copied prose;
- every record points to a public report/URL and is tagged `historical`;
- only indicators explicitly named in the cited public reporting;
- timestamps reflect the public evidence, so old records may be published as
  `expired` (the UI and API show the status and first/last-seen dates);
- the curated compilation is released under CC0-1.0; the underlying facts are
  attributed to the cited reports.

Files:

- `sources.json` — source catalogue entry shown in the UI/meta.
- `observations.json` — `RawObservation` records accepted by the build pipeline.
