# Third-party notices

Pig IOC code is MIT-licensed (see [LICENSE](LICENSE)). This file credits the
third-party data, fonts and assets used by the project. Threat-feed data is
covered separately by the per-source catalog in [docs/SOURCES.md](docs/SOURCES.md);
only sources whose terms allow republication are published.

## World map geometry

- **Natural Earth** — `public/geo/world-110m.geojson`, derived from
  *Admin 0 – Countries* (1:110m) via the
  [nvkelso/natural-earth-vector](https://github.com/nvkelso/natural-earth-vector)
  GeoJSON distribution.
  Source: [naturalearthdata.com](https://www.naturalearthdata.com/).
  License: **public domain**. Natural Earth data is free to use, modify and
  redistribute without attribution; we credit the project as a matter of good
  practice.
- Processing applied for the web: Antarctica removed (no indicator geo maps to
  it), country properties reduced to ISO 3166-1 alpha-2 code and English name
  (with `ISO_A2`/`NAME` aliases retained for the map renderer), coordinates
  rounded to two decimal places and consecutive duplicate points removed. No
  external tiles, CDNs or network requests are used at runtime.

## Typefaces

- **Manrope** — the "Pig IOC" wordmark in `public/brand/*.svg` and the React
  `BrandLockup` is converted to vector outlines from the Manrope variable font.
  Source: [github.com/googlefonts/manrope](https://github.com/googlefonts/manrope).
  License: **SIL Open Font License 1.1**
  (Copyright 2018 The Manrope Project Authors). The font software itself is not
  redistributed with Pig IOC — only outlined glyph shapes are embedded in the
  brand artwork, which the OFL permits.

## Icons and brand artwork

- The Pig IOC mark, wordmark, favicons, app icons, Open Graph card and the
  `src/icons` glyph set (source-category, indicator-type and threat-category
  icons) are original artwork drawn for this project. No third-party icon pack,
  icon font or clip-art is bundled, and no Simple Icons or other external icon
  assets are used by these files.
- The wordmark is set in Manrope as noted above; every other shape is
  hand-built geometry.

## Runtime dependencies

JavaScript dependencies are listed in `package.json` / `package-lock.json` and
retain their own licenses (all permissive: MIT, ISC, BSD, Apache-2.0). No
third-party code or data is loaded from a CDN at runtime: the app, its icons,
its map geometry and its dataset are served from the same origin.

## Data sources

- **IP geolocation / ASN** — DB-IP Lite (CC BY 4.0), attributed in the served
  dataset metadata and in [docs/SOURCES.md](docs/SOURCES.md).
- **Threat intelligence feeds** — 40+ open feeds, CERT/government notices,
  vendor advisories, community lists and research feeds. Each source's license,
  redistribution flag and required attribution are recorded in
  [docs/SOURCES.md](docs/SOURCES.md) and in `data/v1/meta.json`; every published
  indicator carries the ids, licence identifiers and source URLs of the feeds that reported it; the licence/attribution text is published in `meta.json`, `sources.json` and the Sources page, and must be preserved when redistributing derived datasets. Share-alike sources (e.g. Phishing.Database is MIT; KADhosts, CIRCL MISP OSINT and malware-filter phishing output are CC BY-SA 4.0) retain their upstream terms; the curated research overlay cites its public-report sources in `data/curated/README.md`.

## Build tooling (not distributed)

PNG assets were rasterised with Chromium and ImageMagick during development.
These are build-time tools only; no ImageMagick or Chromium code or data ships
with the site.
