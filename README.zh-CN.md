<div align="center">

<img src="public/brand/og.png" alt="Pig IOC" width="720" />

# Pig IOC

**免费 IP / 域名威胁情报——自动采集、校验、增强，并以开放静态 API 提供服务。**

[![License: MIT](https://img.shields.io/badge/license-MIT-14171a.svg)](LICENSE)
[![Sources](https://img.shields.io/badge/public%20sources-78-e58a9e.svg)](docs/SOURCES.md)
[![API](https://img.shields.io/badge/api-static%20JSON-14171a.svg)](docs/API.md)

Pig IOC 持续采集公开威胁情报源、CERT/国家网络安全通报、企业安全公告与社区研究，
对每一条指标进行标准化、校验、去重、分类与质量评分，为 IP 补充地理位置与 ASN
信息，并发布为可缓存、可离线使用的静态 JSON 服务与完整数据集导出。

</div>

---

## 核心特性

- **78 个公开来源配置 + 一个可追溯的历史情报补充集**：开放 IOC Feed、CERT 与国家网络安全平台、企业安全公告、社区黑名单、研究博客，以及可配置的微信公众号 RSS 桥接源。公开数据集目前包含 **约 22 万条 IP/域名/哈希/CVE 指标**，其中包括 CC-BY-SA 许可数据与带明确来源/许可义务的历史情报。
- **清理后的情报而非原始噪声**：IP/CIDR/域名/URL/哈希/CVE 严格规范化与校验、跨源去重、威胁分类、置信度与质量评分、白名单/噪声过滤、过期状态管理。
- **地理位置与网络增强**：基于免费的 DB-IP Lite 库为每个 IP 解析国家/地区/城市/经纬度及 ASN 组织信息，前端在内置世界地图上可视化。
- **情报服务化**：无服务器静态 JSON API，支持哈希分片精确查询、可浏览 Feed、元数据、JSON Schema 与 OpenAPI；每日数据集附带 JSONL、CSV、STIX 2.1、MISP 完整导出；`npm run serve` 可在本地启动同样的 API 并提供服务端查询端点。
- **来源可追溯**：每条指标记录来源 ID、时间、许可证标识与来源链接；各来源的署名要求发布在来源目录与数据集元数据中。仅发布允许再分发的数据源。完整清单与条款见 [docs/SOURCES.md](docs/SOURCES.md)。
- **快速、离线优先的界面**：世界地图仪表盘、通用查询、可筛选 Feed、来源健康页与 API 文档；明暗主题、中英文双语，无任何 CDN 依赖。
- **GitHub Actions 定时采集**：抓取 → 增强 → 构建 → 校验 → 发布全流程定时执行；降级/回归的采集不会覆盖已发布的优质数据集。

## 界面截图

| 仪表盘 | 指标查询 |
| --- | --- |
| [![仪表盘](docs/screenshots/dashboard-light.webp)](docs/screenshots/dashboard-light.webp) | [![指标查询](docs/screenshots/lookup-ip.webp)](docs/screenshots/lookup-ip.webp) |
| **情报流** | **来源与许可证** |
| [![情报流](docs/screenshots/feed.webp)](docs/screenshots/feed.webp) | [![数据来源](docs/screenshots/sources.webp)](docs/screenshots/sources.webp) |
| **深色主题** | **简体中文** |
| [![深色主题](docs/screenshots/dashboard-dark.webp)](docs/screenshots/dashboard-dark.webp) | [![中文界面](docs/screenshots/dashboard-zh.webp)](docs/screenshots/dashboard-zh.webp) |

<p align="center"><img src="docs/screenshots/api.webp" alt="静态 API 文档" width="720" /></p>

## 快速开始

需要 Node.js 22.12 或更新版本。

```bash
npm ci
npm run dev            # http://127.0.0.1:5174/
```

仓库内置小型种子数据集（`public/data/v1/`），前端可离线直接运行。本地重建数据：

```bash
npm run data:seed      # 重新生成提交到仓库的种子数据
npm run serve          # 本地静态 API + 查询端点：http://127.0.0.1:8787/
```

完整采集流程：

```bash
npm run sources:validate
npm run crawl -- --max-records 500      # 输出到 .crawl-output/（已忽略提交）
npm run geo:update                      # DB-IP Lite 城市 + ASN 库（CC BY 4.0）
npm run data:build -- --require-geo     # 生成 public/data/v1/ 与导出
npm run data:verify
```

生产构建：

```bash
npm run build          # 输出到 dist/，默认 base 路径 /pigioc/
npm run preview
```

## 数据来源

来源以 YAML 文件声明在 `sources/` 下，按 `open-ioc`、`cert`、`government`、
`vendor`、`community`、`wechat`、`research` 分类，并记录格式、许可证、再分发策略与
署名要求。完整目录、使用条款与新增来源方法见 [docs/SOURCES.md](docs/SOURCES.md)。

只有允许再分发的数据源会进入公开服务；条款受限的源可在本地处理，但其指标不会
出现在公开输出中。

## 情报 API

服务是纯静态 JSON API，无需账号、API Key 或埋点。

```
data/v1/meta.json                        数据集元数据、来源目录、分片桶数、署名信息
data/v1/lookup/<type>/<bucket>.json      精确查询分片（ipv4、ipv6、domain、url、哈希、cve、cidr）
data/v1/feeds/<type>/<page>.json         可浏览指标分页
data/v1/geo/countries.json               世界地图聚合数据
data/v1/sources.json                     来源目录与健康状态
data/v1/schema.json                      单条指标的 JSON Schema
data/v1/openapi.yaml                     OpenAPI 3.1 描述
```

查询只需一次 `fnv1a32(规范化值) % 桶数` 的分片请求；详见
[docs/API.md](docs/API.md) 与 [docs/EXAMPLES.md](docs/EXAMPLES.md) 中的客户端示例。

每次数据集发布同时提供完整导出：`all.jsonl.gz`、`ip.jsonl.gz`、`domain.jsonl.gz`、
`all.csv.gz`、`stix-bundle.json.gz`（STIX 2.1）、`misp-event.json.gz`（MISP 2.4）。

## 工作原理

```
sources/*.yaml ─► 爬虫（GitHub Actions）─► 原始观测记录
        │                                        │
        │                          规范化 · 校验 · 去重 · 分类
        │                          评分 · 地理/ASN 增强
        │                                        │
        └──────────────────────────────► 静态数据集构建
                                                 │
                  meta · 查询分片 · Feed · 地理统计 · Schema
                                                 │
                          GitHub Release 资产  ─►  GitHub Pages
                                                 │
                                   界面 / 静态 API / 完整导出
```

架构、数据模型、质量方法与部署说明：
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、
[docs/DATA-MODEL.md](docs/DATA-MODEL.md)、
[docs/METHODOLOGY.md](docs/METHODOLOGY.md)、
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

## 隐私

Pig IOC 是静态站点与静态 API：请求期没有后端、没有埋点、没有用户账号。界面只读取
同源的 JSON 数据，查询完全在浏览器内完成；数据采集在 GitHub Actions 中运行，不涉及
终端用户数据。

## 许可证

代码：[MIT](LICENSE)。威胁数据沿用各来源的许可证，仅在允许时再分发；每条指标与每个
来源都带有许可证与署名信息。IP 地理位置数据来自
[DB-IP](https://db-ip.com)（CC BY 4.0）；世界地图使用公有领域的 Natural Earth 数据。
详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [docs/SOURCES.md](docs/SOURCES.md)。
