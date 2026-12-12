# Pig IOC data sources

Pig IOC collects **indicator facts** — IP addresses, CIDR ranges, domains, URLs,
file hashes and CVE identifiers — from free, public threat-intelligence sources
and republishes them only when the source licence allows it.

This document is the authoritative catalog reference: methodology, the full
source table (licence, redistribution decision, attribution, health), the
licensing policy, Chinese-government and WeChat source rules, operational
commands, and the list of known-dead endpoints.

- Source configuration: [`sources/`](../sources) (one YAML per source, schema in
  [`sources/SCHEMA.md`](../sources/SCHEMA.md))
- Crawler hand-off contract: [`docs/PIPELINE-CONTRACT.md`](PIPELINE-CONTRACT.md)
- Crawler code: [`scripts/crawl/`](../scripts/crawl) and
  [`scripts/lib/`](../scripts/lib)

---

## Methodology

1. **Curation, not brute force.** Every source is a named public feed, advisory
   list or research feed maintained by a recognisable organisation (CERT,
   government, vendor, community project). Sources are only added after the
   feed URL, payload format, licence and terms of use have been checked.
2. **Licence first.** Each source records its licence name and URL and an
   explicit `redistribute` decision. Sources whose terms forbid republication
   (Spamhaus, most vendor blogs, national CERT notices without an open licence,
   …) are still configured for local enrichment where their terms permit it —
   but they are marked `redistribute: false`, and the pipeline drops their
   indicators from published data.
3. **Facts only.** The crawler stores only the indicator value, a type hint, a
   ≤300 character context snippet (title/short surrounding text), tags,
   categories, family/CVE hints and the source/article URL. Article bodies,
   PDFs and images are never stored or republished.
4. **Respectful crawling.** Per-host rate limits and a shared default HTTP cache
   (conditional GET with ETag/Last-Modified) keep request volume low. Article
   fetching is bounded (`maxArticles`), list parsing is bounded
   (`maxRecords`), and sites whose robots.txt/ToS or bot protection disallow
   automated collection are configured as disabled with an explanatory note.
5. **Verified live.** Every enabled source was exercised against the real
   endpoint during development; the "live check" column records the outcome on
   **2026-12-12** (`ok`, `degraded`, `failed`, `disabled`, `skipped`). Network
   failures caused by the build environment (egress filtering, GitHub raw rate
   limits, geo-blocking) are called out explicitly — they are not source death.

### Crawled formats

| Format | Used for | Parser |
| --- | --- | --- |
| `txt` | plain blocklists, netsets, defanged lists | `scripts/lib/parsers/txt.mjs` |
| `hosts` | hosts-file domain blocklists (`0.0.0.0 domain`) | `hosts.mjs` |
| `csv` | abuse.ch exports, honeypot lists, community CSVs | `csv.mjs` |
| `json` | government/community JSON feeds | `json.mjs` |
| `rss` / `atom` | CERT/vendor/research feeds (RSS 2.0, RSS 1.0/RDF, Atom) | `rss.mjs`, `atom.mjs` |
| `stix` | STIX 2.1 bundles (indicators, observed-data, observables) | `stix.mjs` |
| `misp` | MISP event exports and feed manifests | `misp.mjs` |
| `html-list` | CERT/vendor listing pages with optional article fetching | `html-list.mjs` |
| `html-article` | fixed IOC-rich advisory pages | `html-article.mjs` |
| `wechat-rss` | WeChat public accounts through a configured RSS bridge | `wechat-rss.mjs` |
| `api` | JSON APIs with field mapping and page/offset/cursor/link pagination | `api.mjs` |

---

## Licensing and redistribution policy

Redistribution is only enabled when the licence explicitly permits
republication. The validator (`npm run sources:validate`) **rejects**
`redistribute: true` for licences without such a grant and requires an
`attribution` string for attribution-bearing licences.

| Decision | Meaning | Examples in this catalog |
| --- | --- | --- |
| `redistribute: true` | Indicators may appear in published Pig IOC feeds/API/exports. Attribution is shown in the source catalog and per-indicator provenance. Share-alike licences are supported: those records remain under their upstream licence and retain attribution/share-alike obligations. | abuse.ch Feodo Tracker/SSLBL (CC0), IPsum (Unlicense), malware-filter feeds (MIT / CC BY-SA 4.0), Phishing.Database (MIT), KADhosts (CC BY-SA 4.0), CIRCL MISP OSINT (CC BY-SA 4.0), Tor mirror (MIT), CISA/KEV (public domain), NCSC UK (OGL v3.0), CERT-FR (Licence Ouverte 2.0), CERT-EU (CC BY 4.0), ACSC (CC BY 4.0, currently disabled), TweetFeed (CC0) |
| `redistribute: false` | Indicators may be used for local enrichment only where the upstream terms permit it, and are excluded from published data (reported as `redistribution-excluded` in source health). | abuse.ch URLhaus/ThreatFox (current fair-use terms), blocklist.de, FireHOL aggregations, Spamhaus, CINS, Binary Defense, GreenSnow, Emerging Threats, OpenPhish, Turris (CC BY-NC-SA), Hagezi (GPL-3.0), all vendor/research/CERT copyrighted content |
| `enabled: false` | Not crawled by default, with a note explaining why (missing credential, restricted licence, forbidden, blocked from CI, client-rendered, dead endpoint). | abuse.ch URLhaus/ThreatFox, HaGeZi (GPL-3.0 policy exclusion), Spamhaus, DShield, CNVD, CNNVD, CSTIS, Mandiant, 360, QiAnXin, BleepingComputer, SecurityWeek, The Hacker News, 4hou, WeChat bridges |

Attribution requirements implemented by the service: every indicator carries a
`SourceRef` with `id`, `name`, `category`, homepage, feed/article URL and
licence; `meta.json`, `sources.json` and the website's Sources page render the
catalog with licence links and attribution strings. CC-BY/OGL/Licence
Ouverte/MIT/CC-BY-SA sources **must** carry their required attribution text in
the YAML `attribution` field (enforced by validation). CC BY-SA sources are
published with a **share-alike notice**: consumers redistributing the affected
records must preserve the upstream licence, attribution and share-alike terms.
The aggregated database is a collective work; it is not relicensed as MIT.

Credentials (`ABUSECH_AUTH_KEY`, …) are never stored in YAML or committed;
sources reference an environment variable through `auth.env` or a
`${ENV_VAR}` URL template and are reported as `skipped` when it is missing.

---

## Sources

The catalog contains **78** YAML sources in **open-ioc 22 · cert 11 · government 7 · vendor 14 · community 10 · wechat 3 · research 11** categories:
**53 enabled by default** and **25 disabled**, of which
**20** are redistribution-enabled (plus the curated research overlay described
below, for 79 catalogue entries / 54 enabled / 21 redistribution-enabled in the
published dataset). Formats used:
**txt 22 · hosts 1 · csv 6 · json 2 · rss 26 · atom 1 · stix 1 · misp 1 · html-list 13 · html-article 1 · wechat-rss 3 · api 1**.

Legend: **Redist** = indicators may be republished; **Enabled** = crawled by
default; **Live** = result of the 2026-12-12 live smoke run (`—` = disabled by
default, `n/a` = skipped for missing credential).

<!-- SOURCE_TABLE_START -->
| ID | Name | Category | Format | Lang | Feed URL | Licence | Redist | Enabled | Live | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| abusech-feodo-ipblocklist-json | abuse.ch Feodo Tracker — botnet C2 IP blocklist (JS… | open-ioc | json | en | https://feodotracker.abuse.ch/downloads/ipblocklist.json | CC0-1.0 | yes | yes | ok (5) | JSON variant of the Feodo Tracker blocklist with malware family and first/last seen metadata. |
| abusech-feodo-ipblocklist | abuse.ch Feodo Tracker — botnet C2 IP blocklist | open-ioc | txt | en | https://feodotracker.abuse.ch/downloads/ipblocklist.txt | CC0-1.0 | yes | yes | ok (5) | Plain-text blocklist of Feodo Tracker botnet C2 IPs; botnet C2 infrastructure only, no URL/domain records. |
| abusech-sslbl-cert | abuse.ch SSLBL — malicious SSL certificate SHA1 bla… | open-ioc | csv | en | https://sslbl.abuse.ch/blacklist/sslblacklist.csv | CC0-1.0 | yes | yes | ok (15) | CSV of SHA1 certificate fingerprints linked to malware C2; hashes are the primary indicator type. |
| abusech-sslbl-ip | abuse.ch SSLBL — malicious SSL/TLS IP blocklist | open-ioc | txt | en | https://sslbl.abuse.ch/blacklist/sslipblacklist.txt | CC0-1.0 | yes | no | — | Disabled: as of 2026-12-12 the published file contains only the comment header (retired/empty list upstream). Kept documented; the SSLBL certificate … |
| abusech-threatfox-recent | abuse.ch ThreatFox — recent IOCs | open-ioc | csv | en | https://threatfox-api.abuse.ch/v2/files/exports/${ABUSECH_A… | abuse.ch Terms of Use (fair use) | no | no | — | Requires the free abuse.ch Auth-Key (ABUSECH_AUTH_KEY); new export URL form since 2026-10-21. Covers ip:port, domain, URL and hash IOCs. health: miss… |
| abusech-urlhaus-recent | abuse.ch URLhaus — recent malware distribution URLs | open-ioc | csv | en | https://urlhaus-api.abuse.ch/v2/files/exports/${ABUSECH_AUT… | abuse.ch Terms of Use (fair use) | no | no | — | Requires the free abuse.ch Auth-Key (ABUSECH_AUTH_KEY); since 2026-10-21 file exports use the /v2/files/exports/<key>/ URL form. Source is skipped wh… |
| binarydefense-banlist | Binary Defense — Artillery banlist | open-ioc | txt | en | https://www.binarydefense.com/banlist.txt | Copyright — Binary Defense ATIF/Banlist ter… | no | yes | ok (10) | Public banlist of hosts observed attacking Binary Defense sensors; commercial resale prohibited, not republished. |
| blocklistde-all | blocklist.de — all attacking IPs | open-ioc | txt | en | https://lists.blocklist.de/lists/all.txt | Copyright — blocklist.de terms (free for no… | no | yes | ok (10) | Aggregated IPs reported for SSH/FTP/mail/HTTP brute force and scanning; non-commercial use only, indicators are not republished. |
| blocklistde-ssh | blocklist.de — SSH brute-force IPs | open-ioc | txt | en | https://lists.blocklist.de/lists/ssh.txt | Copyright — blocklist.de terms (free for no… | no | yes | ok (10) | SSH brute-force reporting subset of blocklist.de; non-commercial use only, not republished. |
| cins-badguys | CINS Army — bad guy IP list | open-ioc | txt | en | https://cinsscore.com/list/ci-badguys.txt | Copyright — CINS Army list terms (non-comme… | no | yes | ok (10) | IPs with malicious activity reported by CINS sensors; non-commercial use, not republished. |
| digitalside-latest-iocs | DigitalSide OSINT — latest IP list | open-ioc | txt | en | https://osint.digitalside.it/Threat-Intel/lists/latestips.t… | Copyright — DigitalSide OSINT list terms (v… | no | no | — | Disabled: osint.digitalside.it timed out from our test environment (connection timeout on multiple attempts). Enable after verifying reachability and… |
| dshield-blocklist | SANS ISC DShield — top offending /24 networks | open-ioc | csv | en | https://feeds.dshield.org/block.txt | Copyright — SANS ISC / DShield data usage t… | no | no | — | Disabled: feeds.dshield.org returns HTTP 403 to our automated client from this environment (anti-bot block). Format is a commented tab-separated bloc… |
| et-compromised-ips | Emerging Threats — compromised IPs | open-ioc | txt | en | https://rules.emergingthreats.net/blockrules/compromised-ip… | Copyright — Emerging Threats Open rules lic… | no | yes | ok (10) | Plain list of compromised hosts published as part of the ET Open ruleset; non-commercial use, not republished. |
| firehol-level1 | FireHOL blocklist — level 1 (netset) | open-ioc | txt | en | https://raw.githubusercontent.com/firehol/blocklist-ipsets/… | Copyright — FireHOL aggregation of upstream… | no | yes | ok (15) | Aggregation of full IPs/networks (no sub-nets) from well-known malware/scanning feeds; mixed upstream licences, not republished. |
| firehol-level2 | FireHOL blocklist — level 2 (netset) | open-ioc | txt | en | https://raw.githubusercontent.com/firehol/blocklist-ipsets/… | Copyright — FireHOL aggregation of upstream… | no | yes | failed | Broader aggregation than level 1; higher false-positive risk, mixed upstream licences, not republished. health: fetch failed |
| firehol-level3 | FireHOL blocklist — level 3 (netset) | open-ioc | txt | en | https://raw.githubusercontent.com/firehol/blocklist-ipsets/… | Copyright — FireHOL aggregation of upstream… | no | yes | ok (10) | Most aggressive FireHOL level; highest coverage and highest false-positive risk, not republished. |
| greensnow-blocklist | GreenSnow — attacking IP blocklist | open-ioc | txt | en | https://blocklist.greensnow.co/greensnow.txt | Copyright — GreenSnow blocklist terms (no e… | no | yes | ok (10) | IPs harvested from honeypots for scans and brute force; no explicit republication licence, used for enrichment only. |
| openphish-public-feed | OpenPhish — public phishing URL feed | open-ioc | txt | en | https://raw.githubusercontent.com/openphish/public_feed/ref… | Copyright — OpenPhish public feed terms (fr… | no | yes | ok (10) | Official openphish.com/feed.txt redirects to the GitHub-hosted public feed mirror; used for local enrichment only, not republished. |
| sans-isc-suspicious-domains | SANS ISC — suspicious domains feed (legacy URL) | open-ioc | txt | en | https://isc.sans.edu/feeds/suspiciousdomains_High.txt | Copyright — SANS ISC data usage terms | no | no | — | Known-dead URL: /feeds/suspiciousdomains_High.txt now returns HTTP 404. Kept disabled as documentation of a retired endpoint; the ISC diary RSS sourc… |
| spamhaus-drop | Spamhaus DROP — hijacked/leased netblocks | open-ioc | txt | en | https://www.spamhaus.org/drop/drop.txt | Copyright — Spamhaus DROP terms of use (red… | no | no | — | Disabled: Spamhaus terms prohibit redistribution and require agreement for commercial use. Kept in the catalog for operators with a Spamhaus data lic… |
| spamhaus-edrop | Spamhaus EDROP — hijacked/leased netblocks (extende… | open-ioc | txt | en | https://www.spamhaus.org/drop/edrop.txt | Copyright — Spamhaus DROP terms of use (red… | no | no | — | Disabled: Spamhaus redistribution restrictions apply (see spamhaus-drop). |
| turris-greylist | Turris Sentinel — greylist (attacking IPs) | open-ioc | csv | en | https://view.sentinel.turris.cz/greylist-data/greylist-late… | CC-BY-NC-SA-4.0 | no | yes | ok (15) | Honeypot-observed greylisted addresses with service tags; CC BY-NC-SA 4.0 forbids commercial reuse, not republished. |
| acsc-advisories | Australian Cyber Security Centre — alerts (RSS) | cert | rss | en | https://www.cyber.gov.au/rss/alerts | CC-BY-4.0 | yes | no | — | Disabled: cyber.gov.au timed out from our test environment on every attempt (likely geo/egress filtering). Australian government content is CC BY 4.0… |
| cccs-alerts | Canadian Centre for Cyber Security — alerts and adv… | cert | html-list | en | https://www.cyber.gc.ca/en/alerts-advisories | Copyright — Government of Canada / Cyber Ce… | no | yes | ok (13) | Large Angular-rendered listing page; alert links are extracted directly. Copyrighted; facts only, not republished. |
| cert-eu-threat-intelligence | CERT-EU — threat intelligence publications | cert | rss | en | https://cert.europa.eu/publications/threat-intelligence-rss | CC-BY-4.0 | yes | yes | ok (15) | CERT-EU threat-intelligence publications RSS; EC reuse policy authorises CC BY 4.0 reuse. |
| certfr-advisories | CERT-FR — alerts and advisories | cert | rss | fr | https://cert.cyber.gouv.fr/feed/ | Licence Ouverte 2.0 (Etalab open licence) | yes | yes | ok (15) | French government CERT advisories; Licence Ouverte 2.0 permits reuse with attribution. |
| cisa-advisories | CISA — cybersecurity advisories | cert | rss | en | https://www.cisa.gov/cybersecurity-advisories/all.xml | Public domain (U.S. Government work, 17 USC… | yes | yes | ok (15) | CISA advisory RSS (all types); mostly CVE/vulnerability context, IOCs extracted from advisory pages. |
| cncert-malware-notices | CNCERT/CC — 恶意代码 (malware notices) | cert | html-list | zh-CN | https://www.cert.org.cn/portal/yjtb/eydmtb/A001001002index_… | Copyright — 国家互联网应急中心 (CNCERT/CC) copyright… | no | yes | ok (15) | CNCERT malicious-code notices (includes posts listing malicious domains/IPs, e.g. 银狐 campaigns). Facts only; not republished. |
| cncert-vuln-notices | CNCERT/CC — 漏洞公告 (vulnerability notices) | cert | html-list | zh-CN | https://www.cert.org.cn/portal/yjtb/ldtb/A001001001index_1.… | Copyright — 国家互联网应急中心 (CNCERT/CC) copyright… | no | yes | ok (10) | CNCERT vulnerability announcement list (UTF-8). Copyrighted government notices: only facts (IOC/CVE, title, ≤300 char context) are stored and nothing… |
| jpcert-cc-en | JPCERT/CC — English RSS | cert | rss | en | https://www.jpcert.or.jp/english/rss/jpcert-en.rdf | Copyright — JPCERT/CC copyright; no republi… | no | yes | ok (14) | JPCERT/CC English RDF feed (RSS 1.0); copyright-protected, used for local enrichment only. |
| jpcert-cc-ja | JPCERT/CC — Japanese RSS | cert | rss | ja | https://www.jpcert.or.jp/rss/jpcert.rdf | Copyright — JPCERT/CC copyright; no republi… | no | yes | ok (10) | JPCERT/CC Japanese RDF feed (RSS 1.0); copyright-protected, used for local enrichment only. |
| jvn-jp | JVN (Japan Vulnerability Notes) — RSS | cert | rss | ja | https://jvn.jp/rss/jvn.rdf | Copyright — JVN terms of use (no republicat… | no | yes | ok (3) | Japanese vulnerability notes feed; vulnerability/CVE context, copyright-protected. |
| ncscuk-advisories | NCSC UK — advisories and guidance | cert | rss | en | https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml | OGL-3.0 (Open Government Licence) | yes | yes | ok (13) | NCSC UK full RSS feed (reports, guidance, blog posts); OGL v3.0 allows reuse with attribution. |
| cisa-advisories-fixed | CISA #StopRansomware advisories (fixed article URLs) | government | html-article | en | https://www.cisa.gov/news-events/cybersecurity-advisories/a… | Public domain (U.S. Government work, 17 USC… | yes | yes | ok (15) | IOC-rich fixed advisory pages (Black Basta / Play ransomware); demonstrates the html-article format and keeps a slow-changing, high-quality baseline … |
| cisa-kev | CISA — Known Exploited Vulnerabilities catalog | government | json | en | https://www.cisa.gov/sites/default/files/feeds/known_exploi… | Public domain (U.S. Government work, 17 USC… | yes | yes | ok (15) | Authoritative U.S. catalog of actively exploited CVEs; CVE-only indicator type, public domain. |
| cnnvd-vuln-info | 国家信息安全漏洞库 (CNNVD) — 漏洞信息 | government | html-list | zh-CN | https://www.cnnvd.org.cn/ | Copyright — CNNVD copyright; factual extrac… | no | no | — | Disabled: cnnvd.org.cn is a client-rendered SPA (the HTML shell contains no notice list); collecting would require reverse-engineering its private AP… |
| cnvd-vuln-info | 国家信息安全漏洞共享平台 (CNVD) — 漏洞信息 | government | html-list | zh-CN | https://www.cnvd.org.cn/ | Copyright — CNVD copyright; factual extract… | no | no | — | Disabled: cnvd.org.cn returns HTTP 521 (JS cookie challenge) to automated clients; requires browser automation, which we do not implement for nationa… |
| cstis-threat-notices | 工信部网络安全威胁和漏洞信息共享平台 (CSTIS) — 风险提示 | government | html-list | zh-CN | https://www.cstis.cn/ | Copyright — CSTIS platform copyright; factu… | no | no | — | Disabled: cstis.cn returned connection timeouts on every attempt from our environment and the site only answers during 08:00–20:00 CST. Item selector… |
| cverc-ransomware-news | 国家计算机病毒应急处理中心 — 勒索软件动态 (CVERC ransomware news) | government | html-list | zh-CN | https://www.cverc.org.cn/head/lesuoruanjian/mulu.htm | Copyright — CVERC (国家计算机病毒应急处理中心) copyright… | no | yes | ok (5) | CVERC ransomware news list; copyrighted government content, facts only and not republished. |
| cverc-virus-report | 国家计算机病毒应急处理中心 — 流行病毒预报 (CVERC monthly virus report) | government | html-list | zh-CN | https://www.cverc.org.cn/ | Copyright — CVERC (国家计算机病毒应急处理中心) copyright… | no | no | — | Disabled: the monthly 病毒预报 pages are narrative/image-heavy reports that produced no extractable IOCs in the live check; the ransomware-news list is e… |
| 360-threat-intelligence | 360 威胁情报中心 (360 Threat Intelligence Center) | vendor | html-list | zh-CN | https://ti.360.net/blog/ | Copyright — 360 Threat Intelligence Center … | no | no | — | Disabled: ti.360.net serves an anti-bot JavaScript challenge instead of content to non-browser clients; collecting would require headless-browser aut… |
| aliyun-security-community | 阿里云开发者社区 — 安全 (Aliyun security community) | vendor | html-list | zh-CN | https://developer.aliyun.com/group/security | Copyright — Alibaba Cloud developer communi… | no | yes | ok (11) | Chinese cloud-vendor developer community security section; titles often carry CVEs, facts only. |
| checkpoint-research | Check Point Research | vendor | rss | en | https://research.checkpoint.com/feed/ | Copyright — Check Point Research copyright;… | no | yes | ok (10) | Check Point Research RSS; IOC-rich articles, facts only and not republished. |
| cloudflare-blog | Cloudflare Blog — security & threat research | vendor | rss | en | https://blog.cloudflare.com/rss/ | Copyright — Cloudflare website terms; no re… | no | yes | ok (10) | Cloudflare security blog RSS; selected posts contain attack infrastructure, facts only. |
| fortinet-threat-research | Fortinet — threat research blog | vendor | rss | en | https://www.fortinet.com/blog/threat-research/rss.xml | Copyright — Fortinet copyright; no republic… | no | no | — | Disabled: the documented blog RSS path returns HTTP 404 and no replacement feed was found on the site; enable after locating the current feed URL. |
| mandiant-blog | Mandiant — threat research blog | vendor | rss | en | https://www.mandiant.com/resources/blog/rss.xml | Copyright — Mandiant copyright; no republic… | no | no | — | Disabled: mandiant.com returns HTTP 403 with a Cloudflare bot challenge to automated clients from our environment. |
| microsoft-security-blog | Microsoft Security Blog | vendor | rss | en | https://www.microsoft.com/en-us/security/blog/feed/ | Copyright — Microsoft copyright; no republi… | no | yes | ok (10) | Microsoft threat-intelligence blog RSS; article pages are scanned for IOCs, facts only and not republished. |
| msrc-security-updates | Microsoft MSRC — Security Update Guide API | vendor | api | en | https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability | Copyright — Microsoft API Terms of Use (no … | no | yes | ok (15) | Public MSRC Security Update Guide (OData) API; returns the latest 500 advisories per request. Microsoft API terms forbid republication, so this feeds… |
| qianxin-threat-intelligence | 奇安信威胁情报中心 — 博客 (QiAnXin TI blog) | vendor | html-list | zh-CN | https://ti.qianxin.com/blog/ | Copyright — 奇安信 (QiAnXin) copyright; no rep… | no | no | — | Disabled: ti.qianxin.com/blog is a Nuxt client-rendered SPA; the SSR shell contains no article links or content, so the list cannot be crawled withou… |
| sans-isc-diary | SANS Internet Storm Center — diaries | vendor | rss | en | https://isc.sans.edu/rssfeed.xml | Copyright — SANS ISC copyright/data usage t… | no | yes | ok (2) | SANS ISC handler diaries RSS. Article fetching is disabled: diary pages redirect automated clients to a CAPTCHA, so only the RSS summaries (which fre… |
| securelist-blog | Kaspersky Securelist | vendor | rss | en | https://securelist.com/feed/ | Copyright — Kaspersky Securelist copyright;… | no | yes | ok (10) | Kaspersky research blog RSS; IOC-rich articles, facts only and not republished. |
| talos-blog | Cisco Talos — threat research blog | vendor | rss | en | https://blog.talosintelligence.com/rss/ | Copyright — Cisco Talos copyright; no repub… | no | yes | ok (15) | Cisco Talos research blog (RSS); IOC-rich articles, facts only and not republished. |
| unit42-blog | Palo Alto Networks Unit 42 — threat research | vendor | rss | en | https://unit42.paloaltonetworks.com/feed/ | Copyright — Palo Alto Networks Unit 42 copy… | no | yes | ok (7) | Unit 42 research blog RSS; IOC-rich articles, facts only and not republished. |
| welivesecurity-blog | ESET WeLiveSecurity | vendor | rss | en | https://www.welivesecurity.com/en/rss/feed/ | Copyright — ESET WeLiveSecurity terms; no r… | no | yes | ok (2) | ESET research blog RSS; IOC-rich articles, facts only and not republished. |
| circl-misp-osint | CIRCL MISP OSINT feed | community | misp | en | https://www.circl.lu/doc/misp/feed-osint/manifest.json | CC-BY-SA-4.0 (CIRCL MISP OSINT feed; mixed upstream event licences) | yes | yes | ok (280) | MISP feed manifest (object map keyed by event UUID); the crawler fetches the 60 most recent events by default (`options.maxManifestEvents`). CC BY-SA 4.0: published indicators retain upstream event licences, attribution and share-alike obligations. |
| hagezi-tif-domains | HaGeZi — Threat Intelligence Feed (domains) | community | txt | en | https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wi… | GPL-3.0 | no | no | — | Disabled by default: the feed is ~14 MB and jsDelivr throttling made it exceed the 180 s source budget from CI. GPL-3.0 data also has copyleft implic… |
| ipsum-aggregator | IPsum — aggregated malicious IP list | community | txt | en | https://raw.githubusercontent.com/stamparm/ipsum/master/ips… | Unlicense | yes | yes | ok (15) | Daily aggregation of 30+ public blocklists; each line is "IP<TAB>occurrence-count", the count is kept as tag context. Unlicense permits republication. |
| kadhosts | KADhosts — anti-scam and malware hosts filter | community | hosts | pl | https://cdn.jsdelivr.net/gh/PolishFiltersTeam/KADhosts@master/KADhosts.txt | CC-BY-SA-4.0 | yes | yes | ok (52000) | Hosts-format Polish/global scam, phishing and malware filter maintained by Filters Heroes (based on CERT Polska and other public feeds). CC BY-SA 4.0: attribution and share-alike obligations apply to published records. |
| malwarefilter-phishing-domains | malware-filter — phishing domain filter | community | txt | en | https://malware-filter.gitlab.io/malware-filter/phishing-fi… | CC-BY-SA-4.0 | yes | yes | ok (16045) | Domain blocklist generated by malware-filter from public phishing feeds. CC BY-SA 4.0: published indicators remain under that licence with attribution and share-alike obligations. |
| malwarefilter-urlhaus-domains | malware-filter — URLhaus domain filter | community | txt | en | https://malware-filter.gitlab.io/malware-filter/urlhaus-fil… | MIT | yes | yes | ok (15) | Plain domain blocklist (one FQDN per line) generated from abuse.ch URLhaus by the malware-filter project. |
| phishing-database-active | Phishing.Database — active phishing domains | community | txt | en | https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt | MIT | yes | yes | ok (220000) | Large active phishing-domain list maintained by the Phishing.Database project (MIT). Capped by `maxRecords` and the global publication cap; the pipeline validates, scores and deduplicates entries like any other source. |
| tor-exit-nodes | Tor exit nodes (SecOps-Institute hourly list) | community | txt | en | https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-A… | MIT | yes | yes | failed | Hourly-updated Tor exit-node IP list (MIT repository). The official check.torproject.org/torbulkexitlist endpoint was unreachable from our environmen… |
| tweetfeed-csv | TweetFeed — community IOCs (CSV) | community | csv | en | https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/m… | CC0-1.0 | yes | yes | ok (15) | Headerless CSV: timestamp, reporter, type, value, tags, source tweet URL; column inference picks the value column automatically. |
| tweetfeed-stix | TweetFeed — community IOCs (STIX 2.1) | community | stix | en | https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/m… | CC0-1.0 | yes | yes | ok (15) | Daily STIX 2.1 bundle of IOCs shared by the infosec community on Twitter/X (CC0 data feeds). |
| wechat-national-security-report | 国家网络安全通报中心 (WeChat public account via bridge) | wechat | wechat-rss | zh-CN | https://wechat2rss.xlab.app/feed/REPLACE_WITH_ACCOUNT_FEED_… | Copyright — WeChat article copyright; bridg… | no | no | — | Disabled by default: configure the bridge feed URL for the 国家网络安全通报中心 account (CAC), verify the bridge operator terms, then enable. Direct mp.weixin.… |
| wechat-qianxin-threat-intel | 奇安信威胁情报中心 (WeChat public account via bridge) | wechat | wechat-rss | zh-CN | https://wechat2rss.xlab.app/feed/REPLACE_WITH_QIANXIN_FEED_… | Copyright — WeChat article copyright; bridg… | no | no | — | Disabled by default: operator-configured WeChat RSS-bridge source. Provide the account feed URL from your own bridge instance and confirm its terms b… |
| wechat-rsshub-security-accounts | Security WeChat accounts via self-hosted RSSHub bri… | wechat | wechat-rss | zh-CN | https://rsshub.example.com/wechat/REPLACE_WITH_ACCOUNT | Copyright — WeChat article copyright; self-… | no | no | — | Disabled by default: template for a self-hosted RSSHub WeChat route (replace host/account). Never point the catalog at mp.weixin.qq.com directly. |
| 4hou | 嘶吼 4Hou (security news via RSS) | research | rss | zh-CN | https://www.4hou.com/feed | Copyright — 4hou copyright; robots.txt Cont… | no | no | — | Disabled: 4hou robots.txt publishes Content-Signal: ai-train=no, use=reference. Crawling for fact extraction is plausibly covered by user-agent Allow… |
| anquanke | 安全客 (AnQuanKe) | research | html-list | zh-CN | https://www.anquanke.com/ | Copyright — 安全客 (360) copyright; no republi… | no | yes | degraded (2) | Chinese security media list (robots.txt allows crawling); facts only and not republished. health: article.fetch_failed: HTTP 404 fetching https://www… |
| bleepingcomputer | BleepingComputer | research | rss | en | https://www.bleepingcomputer.com/feed/ | Copyright — BleepingComputer copyright; no … | no | no | — | Disabled: bleepingcomputer.com returns HTTP 403 with a bot challenge to automated clients from our environment. |
| cyberscoop | CyberScoop | research | rss | en | https://cyberscoop.com/feed/ | Copyright — CyberScoop copyright; no republ… | no | yes | ok (3) | U.S. cybersecurity news RSS; facts only and not republished. |
| darkreading | Dark Reading | research | rss | en | https://www.darkreading.com/rss.xml | Copyright — Dark Reading / Informa copyrigh… | no | yes | degraded (3) | Enterprise security news RSS; article pages often reject automated clients (HTTP 403), so only a few articles are attempted. Facts only, never republ… |
| freebuf | FreeBuf 安全资讯 | research | rss | zh-CN | https://www.freebuf.com/feed | Copyright — FreeBuf (斗象科技) copyright; no re… | no | yes | ok (6) | Chinese security media RSS; article bodies are client-rendered (Nuxt) so only the RSS summaries are parsed for IOCs. Facts only, never republished. |
| krebs-on-security | Krebs on Security | research | rss | en | https://krebsonsecurity.com/feed/ | Copyright — Krebs on Security copyright; no… | no | yes | ok (15) | Investigative security reporting RSS; occasionally includes attacker infrastructure, facts only. |
| secrss | 安全内参 (SecRSS) | research | html-list | zh-CN | https://www.secrss.com/ | Copyright — 安全内参 copyright; no republicatio… | no | yes | ok (13) | Chinese security think-tank media list; robots.txt allows crawling; facts only and not republished. |
| securityweek | SecurityWeek | research | rss | en | https://www.securityweek.com/feed/ | Copyright — SecurityWeek copyright; no repu… | no | no | — | Disabled: securityweek.com returns HTTP 403 (bot challenge) to automated clients from our environment. |
| seebug-paper | Seebug Paper (知道创宇) | research | rss | zh-CN | https://paper.seebug.org/rss/ | Copyright — Seebug Paper (Knownsec) copyrig… | no | yes | ok (15) | Chinese vulnerability-research paper RSS; facts only and not republished. |
| the-hacker-news | The Hacker News | research | atom | en | https://thehackernews.com/feeds/posts/default | Copyright — The Hacker News copyright; no r… | no | no | — | Disabled: the Blogger/Atom feed redirects to FeedBurner, which timed out from our CI environment (UND_ERR_CONNECT_TIMEOUT). Enable where FeedBurner i… |
<!-- SOURCE_TABLE_END -->

---

## Attribution requirements (summary)

| Licence | Attribution requirement |
| --- | --- |
| CC0-1.0 / Unlicense / public domain | Not required; we still credit the provider in `attribution`. |
| MIT (malware-filter, Tor-IP-Addresses mirror, TweetFeed is CC0) | Include the copyright notice + licence text; done via per-source `attribution` and the repo notices. |
| CC-BY-4.0 (CERT-EU, ACSC) | Credit the author/organisation and licence, link the licence. |
| OGL v3.0 (NCSC UK) | "© Crown copyright, National Cyber Security Centre, licensed under the Open Government Licence v3.0". |
| Licence Ouverte 2.0 (CERT-FR) | Credit CERT-FR/ANSSI as the source; keep the licence reference. |
| CC-BY-NC-SA-4.0 (Turris) / GPL-3.0 (HaGeZi) | Non-commercial or copyleft terms are not used for published bulk data in this project, so these remain enrichment-only (`redistribute: false`). CC-BY-SA-4.0 sources (KADhosts, CIRCL MISP OSINT, malware-filter phishing output) **are** published with attribution and share-alike notices. |

---

## Chinese government portals, national CERTs and WeChat

- **CNCERT/CC** (`cert.org.cn`, 国家互联网应急中心) is crawled from its
  *漏洞公告* (vulnerability notices) and *恶意代码* (malware notices) list pages
  over plain HTTPS HTML. The pages are UTF-8; articles are fetched for a bounded
  number of entries and only IOC/CVE facts plus the title/short context are
  kept. The content is copyrighted, so the source is **not redistributable** —
  it powers local enrichment and source health only.
- **CVERC** (国家计算机病毒应急处理中心) ransomware news and monthly virus
  reports are crawled from its HTML list pages with the same facts-only policy.
- **National vulnerability portals CNVD / CNNVD / CSTIS**: CNVD serves a
  JavaScript cookie challenge (HTTP 521), CNNVD is a client-rendered SPA and
  CSTIS was unreachable from our CI environment and only answers during
  08:00–20:00 CST. All three are **configured but disabled** with notes; Pig IOC
  does not implement browser automation or challenge circumvention for
  national vulnerability portals.
- **国家网络安全通报中心 (CAC)** publishes primarily through its WeChat official
  account. Direct `mp.weixin.qq.com` scraping is deliberately **not
  implemented** (platform terms + reliability). Instead the catalog ships
  disabled `wechat-rss` sources that point at a **user-configured WeChat RSS
  bridge** (wechat2rss / self-hosted RSSHub). Operators must configure their own
  bridge feed URL and satisfy the bridge's terms before enabling them. Only
  indicator facts, article titles and article URLs are stored — never article
  bodies.
- Chinese technology media (`安全内参`, `安全客`, `FreeBuf`, `Seebug Paper`,
  `嘶吼`) are crawled for facts only and are **not redistributable**. `4hou` is
  disabled because its robots.txt publishes a `Content-Signal` restricting AI
  use; `安全内参`/`安全客` robots.txt allow crawling.

---

## Source health semantics

`npm run crawl` writes `.crawl-output/run.json` (per-source health) and prints a
summary table:

| Status | Meaning |
| --- | --- |
| `ok` | Payload fetched (or served from a validated cache) and parsed; at least one valid observation, no warnings. |
| `degraded` | Source responded but something was off: some article/page fetches failed, the payload contained only malformed/skipped lines, the origin was down and a **stale cache** entry was used (`fallback: "stale-cache"`), or zero valid indicators were extracted. `error` carries a short note. |
| `failed` | The primary fetch or the format parser failed (HTTP error after retries, timeout, invalid payload). In `--strict` mode any enabled failed source makes the crawl exit non-zero. |
| `skipped` | An enabled source could not run because a required credential environment variable is missing (or the run was interrupted). Not treated as a failure by `--strict`. |
| `disabled` | `enabled: false` in the catalog; not crawled. |
| `fallback` | Set to `stale-cache` when the network was unreachable but a previously cached payload was used; the source status becomes `degraded` so operators notice. |

HTTP layer behaviour behind this: per-attempt timeouts, bounded retries with
exponential backoff and `Retry-After`, per-host minimum interval, redirect limit,
64 MB response cap, conditional GET cache in `.crawl-cache/` (git-ignored),
GBK/GB18030/Big5/UTF-16 charset detection, and raw-gzip decompression for the
occasional server that sends gzip bytes without `Content-Encoding`.

Health is intentionally conservative: a source that suddenly returns an empty
or structurally different payload becomes `degraded` rather than silently
contributing zero indicators.

---

## Commands

```bash
# Validate the whole catalog (exits non-zero on schema/licence errors)
npm run sources:validate

# Validate and print a machine-readable report (useful in CI)
node scripts/crawl/validate-sources.mjs --json

# Show what would be crawled without touching the network
npm run crawl -- --dry-run

# Smoke-run a few sources with bounded output
npm run crawl -- --source abusech-feodo-ipblocklist,tweetfeed-stix --limit 20 --max-records 200

# Crawl one category, debug logging, bypassing the HTTP cache
npm run crawl -- --category open-ioc --log-level debug --no-cache

# Strict release-gate run: fails if any enabled source fails
npm run crawl -- --strict
```

Exit codes: `0` success (degraded sources allowed unless `--strict`), `1`
invalid arguments/catalog errors or a `--strict` failure, `130` interrupted.

---

## How to add a source

1. Copy [`sources/SCHEMA.md`](../sources/SCHEMA.md) and create
   `sources/<category>/<id>.yaml` (id = lowercase kebab-case, file name must
   match). Check the feed is public, free and licensed for redistribution — or
   set `redistribute: false` and explain in `notes`.
2. Fill in `license.name`, `license.url`, `attribution`, `redistribute`,
   `enabled`, `language`, `tags`, `iocTypes`, `rateLimitMs`, `maxRecords` and the
   format-specific `options`.
3. Run `npm run sources:validate`, then a bounded smoke crawl:
   `npm run crawl -- --source <id> --limit 10`.
4. Check the health row: `ok`/`degraded`. If the source is copyright-protected,
   login-gated, client-rendered or robots/ToS-restricted, keep
   `enabled: false` and document why in `notes`.
5. Add a row to this document (the table is generated from the YAML catalog, so
   update the description/notes there) and record the licence in
   `THIRD_PARTY_NOTICES.md` if it requires attribution.

### Adding a WeChat source

Use a `wechat-rss` source with a bridge feed URL you control (wechat2rss,
RSSHub, …), keep `enabled: false` until you have reviewed the bridge operator's
terms and the account's copyright position, and never point the `url` at
`mp.weixin.qq.com` (validation rejects it).

---

## Known-dead or blocked endpoints (recorded 2026-12-12)

| Source | URL | Result |
| --- | --- | --- |
| abuse.ch URLhaus legacy exports | `urlhaus.abuse.ch/downloads/csv_online/` | **HTTP 410** since 2026-10-21: file exports moved to `urlhaus-api.abuse.ch/v2/files/exports/<Auth-Key>/…` (CC0, enabled with `ABUSECH_AUTH_KEY`) |
| abuse.ch ThreatFox legacy exports | `threatfox.abuse.ch/export/csv/recent/` | **HTTP 410**, same Auth-Key migration; new export endpoint configured |
| abuse.ch SSLBL IP list | `sslbl.abuse.ch/blacklist/sslipblacklist.txt` | Returns only the comment header (empty/retired list) — disabled, SSLBL certificate list remains enabled |
| SANS ISC suspicious domains | `isc.sans.edu/feeds/suspiciousdomains_High.txt` | **HTTP 404** (retired URL); ISC diaries RSS enabled instead, diary article pages present a CAPTCHA so only RSS summaries are parsed |
| SANS ISC DShield blocklist | `feeds.dshield.org/block.txt` | **HTTP 403** (bot block) from CI; disabled |
| OpenPhish | `openphish.com/feed.txt` | **HTTP 302** to the GitHub-hosted public mirror; the mirror URL is configured |
| Tor bulk exit list | `check.torproject.org/torbulkexitlist` | Connect timeout from our environment; the hourly SecOps-Institute MIT mirror is configured instead |
| DigitalSide OSINT lists | `osint.digitalside.it/…` | Connect timeout from our environment; disabled pending verification |
| Spamhaus DROP/EDROP | `spamhaus.org/drop/…` | Reachable but redistribution prohibited; disabled |
| CNVD | `cnvd.org.cn` | **HTTP 521** JS cookie challenge; disabled |
| CNNVD | `cnnvd.org.cn` | Client-rendered SPA (no static list); disabled |
| CSTIS | `cstis.cn` | Connect timeout / service hours 08:00–20:00 CST; disabled |
| 360 Threat Intelligence | `ti.360.net/blog/` | Anti-bot JavaScript challenge; disabled |
| QiAnXin TI | `ti.qianxin.com/blog/` | Nuxt client-rendered, no static article list; disabled |
| Mandiant blog | `mandiant.com/resources/blog/rss.xml` | **HTTP 403** Cloudflare bot challenge; disabled |
| Fortinet blog | `fortinet.com/blog/threat-research/rss.xml` | **HTTP 404**, no replacement feed found; disabled |
| BleepingComputer / SecurityWeek / The Record | RSS feeds | **HTTP 403** bot challenges from our environment; BleepingComputer/SecurityWeek disabled |
| The Hacker News | `thehackernews.com/feeds/posts/default` | FeedBurner redirect connect timeout; disabled |
| 4hou | `4hou.com/feed` | Reachable, but robots.txt Content-Signal restricts AI use; disabled by policy |
| CIRCL MISP OSINT feed | `circl.lu/doc/misp/feed-osint/manifest.json` | Reachable; enabled with a 120 s timeout. CC-BY-SA event data is published with attribution/share-alike notices (60 most recent events per crawl). |
| HaGeZi TIF | `cdn.jsdelivr.net/gh/hagezi/…/tif-onlydomains.txt` | Reachable; disabled because GPL-3.0 data is kept enrichment-only under this project's licence policy |
| ACSC (Australia) | `cyber.gov.au/rss/alerts` | Connect timeout (likely geo/egress filtering); disabled |

---

## Limitations and non-goals

- **No browser automation.** Sites that require JavaScript challenge solving or
  client-side rendering (CNVD, CNNVD, 360, QiAnXin, some vendor portals) are
  excluded rather than circumvented.
- **No POST-only APIs in the default catalog.** The `api` format is GET-based;
  ThreatFox's interactive query API is POST-only, so its CSV export is used
  instead. A future `method: POST` option can be added to the schema.
- **No login/paywall content.** Sources requiring authentication beyond a free
  public API key are not configured.
- **No article bodies.** Only indicator facts and short context are persisted.
- **Network reality.** Some sources are unreachable from particular CI runners
  (egress filtering, IPv6 black holes, GitHub raw rate limits). The crawler
  prefers IPv4, retries, and falls back to cached data, marking the source
  `degraded` instead of failing the whole run.


## Curated research overlay

The publishable catalogue also includes one non-YAML overlay:
**`curated-public-reports`** (79th catalogue entry). It adds a small number of
historical indicator facts cited in public threat reports that are otherwise not
available from redistributable feeds (for example the LemonDuck C2 family, a
2021 URLhaus/urlscan payload domain and a public malware-distributor listing).

- `data/curated/observations.json` — indicators with report citations;
- `data/curated/sources.json` — provenance/licence metadata;
- merged by `scripts/data/apply-curated.mjs` before the build;
- marked `priority: true` so entries survive the global publication cap;
- published as `expired` where the cited evidence is old (`--include-expired`),
  with first/last-seen dates and status shown in UI/API;
- compilation licensed **CC0-1.0**; underlying facts are attributed to the cited
  public reports (no report text is copied).

The overlay is transparent and removable: delete `data/curated/` and the workflow
step to publish only feed-derived data.
