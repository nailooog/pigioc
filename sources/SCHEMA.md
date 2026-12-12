# Source configuration schema

Every YAML file under `sources/{open-ioc,cert,government,vendor,community,wechat,research}/`
defines exactly one public intelligence source. `npm run sources:validate`
checks all files against these rules; the crawler ignores invalid files unless
`--strict`.

```yaml
id: abusech-urlhaus              # required, globally unique, [a-z0-9-]
name: URLhaus                    # required, human readable
category: open-ioc               # required: open-ioc|cert|government|vendor|community|wechat|research
format: json                     # required, one of the formats below
url: https://urlhaus.abuse.ch/... # required, feed endpoint (https only)
homepage: https://urlhaus.abuse.ch/ # optional, human page
enabled: true                    # default true
language: en                     # BCP-47 language of the source content
redistribute: true               # may the extracted indicators be republished?
license:                         # required for redistribution sources
  name: CC0-1.0
  url: https://creativecommons.org/publicdomain/zero/1.0/
attribution: "URLhaus by abuse.ch"  # required when license needs attribution
tags: [malware, c2]              # free-form tags applied to every IOC
iocTypes: [url, domain, ipv4]    # hint for validation/extraction
rateLimitMs: 1000                # optional per-host delay floor
timeoutMs: 30000                 # optional request timeout
retries: 2                       # optional retry count
maxRecords: 20000                # cap records contributed by this source
compression: none                # none|gzip (application-level decompressor)
encoding: utf-8                  # optional override (e.g. gbk for some CN pages)
headers:                         # optional extra request headers
  Accept: application/json
options: {}                      # format-specific options, see below
notes: "One sentence about the feed." # optional
```

## Formats and `options`

### `txt`
Line-oriented lists. Comments (`#`, `;`, `//`) and blank lines are ignored.
IOCs may be defanged (`hxxp`, `[.]`, `[:]`). Optional CSV-ish metadata is picked
up heuristically per line.

```yaml
options:
  skipLines: 0
  delimiter: null          # set to split "value,meta" rows
  valueColumn: 0
  tagsColumn: null
```

### `hosts`
Hosts/blocklist format: `0.0.0.0 domain`, `127.0.0.1 domain`, `:: domain`.
`options.commentPrefix: "#"`.

### `csv`
```yaml
options:
  delimiter: ","
  skipLines: 0
  columns:                 # header name -> field, or numeric indexes when no header
    value: indicator
    category: category
    tags: tags            # comma separated
    family: family
    firstSeen: first_seen
    lastSeen: last_seen
    confidence: confidence
```

### `json`
```yaml
options:
  # Minimal dot-path arrays; supports "[*]" wildcard and numeric indexes.
  itemsPath: "$"           # e.g. data.items[*]
  fields:
    value: indicator
    type: type
    category: category
    tags: tags
    family: family
    firstSeen: first_seen
    lastSeen: last_seen
    confidence: confidence
```
Values may also be plain strings; the crawler falls back to recursive IOC
extraction from the objects/strings.

### `rss` / `atom`
RSS/Atom feed. Records are either indicators embedded in item titles/descriptions
or, with `options.fetchArticles: true`, extracted from linked HTML articles.
```yaml
options:
  fetchArticles: true
  maxArticles: 20
  articleContentSelector: "article, .content, .entry-content, .rich_media_content"
  includeLinkAsIoc: false
```

### `stix`
STIX 2.1 JSON bundle; indicators, observed-data and domain-name/ipv4-addr objects
are extracted.

### `misp`
MISP JSON feed / event dump; attribute types ip-src, ip-dst, domain, hostname,
url, md5/sha1/sha256 are mapped.

### `html-list`
Generic HTML listing page (CERT/vendor notice lists).
```yaml
options:
  itemSelector: "ul.list li"
  linkSelector: "a[href]"
  titleSelector: "a"
  dateSelector: "time, .date"
  fetchArticles: true
  maxArticles: 30
  articleContentSelector: "article, .content, .TRS_Editor, .rich_media_content"
```

### `html-article`
One or more fixed article URLs (e.g. a quarterly advisory page).
```yaml
options:
  urls: ["https://example.com/advisory.html"]
  articleContentSelector: "article, .content"
```

### `wechat-rss`
WeChat public-account articles through a user-configured RSS bridge. Direct
`mp.weixin.qq.com` scraping is intentionally not implemented (it violates the
platform terms and is unreliable). Provide the bridge feed URL; the crawler
fetches linked articles, extracts the article body, and pulls IOCs from the
text. Only indicator facts are stored; article text is not republished.
```yaml
options:
  fetchArticles: true
  maxArticles: 20
  articleContentSelector: ".rich_media_content, #js_content, article"
```

### `api`
JSON APIs with a custom item path and field map (same `fields` as `json`), plus
optional auth:
```yaml
auth:
  env: ABUSECH_AUTH_KEY       # secret is read from the environment, never YAML
  header: Auth-Key
options:
  itemsPath: data[*]
  fields: { value: ioc, category: threat_type }
```

## License and redistribution rules

`redistribute: true` is only allowed with a license that permits republication
(CC0, CC-BY with attribution, public domain, Unlicense, or an explicit statement).
Feeds whose terms forbid redistribution are configured with
`redistribute: false`; their indicators are still used for local/enrichment
purposes where permitted but are **not** included in the published data and are
reported in source health output as `redistribution-excluded`.

WeChat-bridge sources are disabled by default; enable them only for feeds you
are allowed to process. Article bodies are never published — only extracted
facts, the source name and the article URL.
