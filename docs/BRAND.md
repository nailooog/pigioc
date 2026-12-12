# Pig IOC brand guidelines

Identity, palette, logo usage, icon set and map asset for **Pig IOC** — free IP
and domain threat intelligence.

- Name: **Pig IOC** (always two words, capital P, capital IOC; never "Pigioc" or "Pig-IOC").
- One-line descriptor: **IP & domain threat intelligence**.
- Sibling brand: Pig BOM. The two share warm paper, ink, pig pink and a flat,
  geometric drawing style; Pig IOC is differentiated by a circular radar scope
  and a deep-teal intelligence accent.

---

## 1. The mark — “snout on the scope”

A pig snout sits at the centre of a radar scope with a single teal contact:
the pig is the sensor, the scope is the collection. The idea is *watching*
(sniffing out, pinging, locating) indicators of compromise.

```
        ○  ← one teal contact (a hit on the scope)
     ┌─────┐
   ◯ │ ▌ ▌ │ ◯   ← pig-pink snout with ink nostrils (shared with Pig BOM)
     └─────┘
        ◯  ← ink scope ring
```

**Construction** (64 × 64 grid, also the `viewBox` of every mark file and the
inline `BrandMark`):

| Part | Geometry | Colour |
| --- | --- | --- |
| Scope ring | circle `r 27.2`, stroke `4` | ink / `currentColor` |
| Snout | rounded rect `33.6 × 19.2`, `rx 9.6`, centred at `(32, 32.4)` | pig pink |
| Nostrils | two rounded rects `5 × 11`, `rx 2.5`, 3.6 apart | ink |
| Contact | circle `r 3.4` at `(46.8, 17.2)` | deep teal |

The ring is drawn with `currentColor` in the React components, so the mark is
legible on light and dark surfaces without a second asset. The snout stays
pink and the nostrils stay ink in both themes. A one-colour variant removes the
palette entirely (nostrils become cut-outs).

**Family ties, not copies:** Pig BOM’s mark is a rounded parcel/snout inside a
squircle with a folded corner. Pig IOC keeps the pink snout and ink nostrils
but changes the silhouette to a circle, adds the radar contact and swaps the
folder fold for a scope ring.

### Lockup

The lockup is the mark followed by the outlined wordmark “Pig IOC”, set in
**Manrope** (SIL OFL 1.1, see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)):
“Pig” at ExtraBold, “IOC” at Bold with `0.13em` tracking, all in ink
(`currentColor` in the React component) with the tittle of the “i” in pig pink.
The wordmark is outlined, so no web font is loaded and nothing reflows.

Lockup grid: 64 units tall; wordmark cap height `38`; baseline `46`; wordmark
starts at `x 82`; total width `291.87` units (aspect ≈ 4.56:1).

### Usage

- **Clear space:** keep at least `12` mark units (≈ 18 % of the lockup height)
  free on every side. Nothing may sit inside the ring or overlap the contact.
- **Minimum sizes:** mark `16 px` (favicons); lockup height `22 px`
  (below that, use the mark alone). Apple/Android icons: mark visual diameter
  ≥ 60 % of the tile.
- **Surfaces:** the colour mark works on paper and on ink because the ring is
  `currentColor`. On photographic or mixed backgrounds use the one-colour
  mark, or place the mark on a paper tile (as the favicon does).
- **Don’t:** recolour the snout, stretch/squash, rotate, add shadows/gradients,
  outline the ring, move the contact, or rebuild the lockup in another
  typeface. Don’t separate the wordmark from the mark in the header; use
  `BrandMark` only when space is genuinely tight.
- **Wordmark tone:** “Pig IOC” in sentence case, never all-caps.

---

## 2. Palette

Warm paper, deep ink, pig pink and a deep-teal intelligence accent. The
product UI defines matching CSS custom properties (`src/styles/app.css`); the
values below are the brand reference.

| Token | Light | Dark surface | Usage |
| --- | --- | --- | --- |
| Paper | `#F6F4EF` | — | Primary background. UI: `--bg` |
| Surface | `#FFFDF9` | `#15191D` | Cards/panels. UI: `--surface` |
| Ink | `#14171A` | `#E9E5DC` (text) / `#0E1114` (bg) | Mark ring, wordmark, text. UI: `--ink` (`#191815` on paper) |
| Pig pink | `#E58A9E` | `#EF9BAD` | Snout, i-tittle, primary accent. UI: `--accent` |
| Pink deep | `#B34A62` | — | Supporting accent for hover/emphasis. UI: `--accent-strong` |
| Intel teal | `#1F6F68` | `#6FC0B5` | Radar contact, intelligence accent, links-on-ink. UI: `--intel` |
| Teal bright | `#3FA39C` | — | Contact on dark artwork (logo-dark, OG). |

The app’s paper/ink tokens are optically warmed (`--ink: #191815` on paper,
`--ink: #E9E5DC` on ink); the artwork uses the cooler `#14171A`. The difference is
imperceptible at logo scale and the React mark inherits `currentColor` anyway.

Approximate usage ratio: **75 % paper/ink surfaces · 15 % ink text · 7 % pink ·
3 % teal.** Pink is the warm, animal accent; teal is the cold, analytical one.
Never use pink for “danger” and teal for “success” — severity colours are
independent (see the UI tokens).

The SVG/Png artwork uses the light values; `logo-dark.svg` and `og.png` use the
inverse treatment (paper ring and wordmark, pink snout, bright teal contact).

---

## 3. Asset inventory

All files live in `public/brand/` and are served from the site root
(`%BASE_URL%brand/…`). Downloads are the files themselves; there is no build
step for consumers.

| File | Size / dimensions | Use |
| --- | --- | --- |
| [`logo.svg`](../public/brand/logo.svg) | 291.87 × 64 viewBox, 8.5 kB | Primary lockup on paper. README/OG/social. |
| [`logo-dark.svg`](../public/brand/logo-dark.svg) | same | Inverse lockup for ink surfaces. |
| [`logo-mark.svg`](../public/brand/logo-mark.svg) | 64 × 64 viewBox, 0.6 kB | Mark on paper. |
| [`logo-mark-mono.svg`](../public/brand/logo-mark-mono.svg) | 64 × 64 viewBox, 0.8 kB | One-colour mark (`currentColor` when inlined). |
| [`favicon.svg`](../public/brand/favicon.svg) | 64 × 64 viewBox, 0.7 kB | Browser tab; paper rounded tile + mark. |
| [`apple-touch-icon.png`](../public/brand/apple-touch-icon.png) | 180 × 180, 5.8 kB | iOS home screen. |
| [`icon-192.png`](../public/brand/icon-192.png) | 192 × 192, 6.4 kB | PWA icon (any + maskable). |
| [`icon-512.png`](../public/brand/icon-512.png) | 512 × 512, 17.7 kB | PWA icon (any + maskable). |
| [`og.png`](../public/brand/og.png) | 1200 × 630, 108 kB | Open Graph / Twitter card. |

`icon-192.png` and `icon-512.png` are maskable-safe: the mark’s visual diameter
is 66 % of the canvas, inside the 80 % safe circle, with an opaque paper
background. The app icons are also declared in
[`public/manifest.webmanifest`](../public/manifest.webmanifest)
(`name`/`short_name` “Pig IOC”, `start_url: "./"`, `display: standalone`,
`background_color`/`theme_color` `#F6F4EF`).

The Open Graph card is ink (`#14171A`) with the inverse lockup, the descriptor
“IP & domain threat intelligence”, a thin teal rule and a very low-contrast
Natural Earth world map at the foot — no extra copy.

---

## 4. React components (`src/icons`)

The header, footer, favicons and OG artwork all come from the same geometry, so
the brand cannot drift between the site and the assets. Everything is inline
SVG — no icon font, no network request, no runtime layout shift.

```tsx
import {
  BrandMark,      // mark only;   { size?, className?, title?, variant? }
  BrandLockup,    // mark+wordmark; same props, `size` = height
  BRAND_PALETTE,  // paper/ink/pink/intel hex tokens
  SourceCategoryIcon,
  TypeIcon,
  ThreatIcon,
} from '@/icons'

<BrandLockup size={26} />            // renders 118.58 × 26 px
<BrandMark size={24} variant='mono' />
```

| Component | Props | Notes |
| --- | --- | --- |
| `BrandMark` | `size = 24`, `className`, `title?`, `variant = 'color' \| 'mono'` | `color` uses `currentColor` for the ring, so it adapts to light/dark headers; snout stays pink, contact teal. `mono` is a single-colour silhouette. |
| `BrandLockup` | `size = 28`, `className`, `title?`, `variant` | Width derived from the intrinsic aspect ratio. Wordmark in `currentColor`; i-tittle pink (ink in `mono`). |
| `SourceCategoryIcon` | `category: SourceCategory`, `size = 24`, `className`, `title?` | 7 glyphs. |
| `TypeIcon` | `type: IocType`, `size = 24`, `className`, `title?` | 9 glyphs. |
| `ThreatIcon` | `category: ThreatCategory`, `size = 24`, `className`, `title?` | 15 glyphs. |

All icons are decorative by default (`aria-hidden`, `focusable={false}`); pass
`title` only when the icon is the sole label. Sizes are in CSS pixels; the
glyph grid is 24 and the stroke is 1.7, so the hairline stays crisp at 12–48 px.

---

## 5. Icon system

One drawing language for every data glyph: **24 × 24 viewBox, 1.7 stroke, round
caps and joins, `currentColor`**, fills only for blips/dots. The same weight as
Pig BOM’s icon set, so the two products feel cut from the same cloth.

**Source categories (7)** — `SourceCategoryIcon`

| Value | Glyph |
| --- | --- |
| `open-ioc` | broadcast / RSS arcs |
| `cert` | shield with check |
| `government` | institution with pediment and columns |
| `vendor` | briefcase |
| `community` | two people |
| `wechat` | speech bubble with typing dots and tail |
| `research` | laboratory flask |

**Indicator types (9)** — `TypeIcon`

| Value | Glyph |
| --- | --- |
| `ipv4` | four address dots |
| `ipv6` | hexagon with a node dot |
| `domain` | globe |
| `url` | chain link |
| `md5` | bare hash |
| `sha1` | hash inside a ring |
| `sha256` | hash inside a shield |
| `cve` | warning triangle |
| `cidr` | address-range segment (three nodes on a line) |

The hash family shares a hash core and grows more enclosed with algorithm
strength (bare → ringed → shielded), which keeps all three distinguishable even
at 12 px where the interior is lost.

**Threat categories (15)** — `ThreatIcon`

| Value | Glyph | Value | Glyph |
| --- | --- | --- | --- |
| `c2` | terminal prompt | `tor` | onion |
| `malware` | bug | `proxy` | relay box with in/out arrows |
| `malware-distribution` | delivery arrow into tray | `ransomware` | padlock |
| `phishing` | fish hook | `exploit` | bomb with fuse spark |
| `botnet` | four-node mesh | `apt` | crosshair |
| `scanner` | magnifier over contacts | `bruteforce` | mallet |
| `spam` | megaphone | `suspicious` | eye |
| | | `other` | ellipsis |

Total: **31 glyphs** (7 + 9 + 15), all hand-drawn for Pig IOC. Glyph files:
`src/icons/{brand,categories,types,threats,base}.tsx` plus outlined wordmark data
in `src/icons/data/wordmark.ts`; the public barrel is `src/icons/index.tsx`.

---

## 6. World map asset

- **File:** [`public/geo/world-110m.geojson`](../public/geo/world-110m.geojson) —
  **164 kB** uncompressed, valid JSON, no external URLs.
- **Source:** Natural Earth *Admin 0 – Countries* (1:110m), via
  `nvkelso/natural-earth-vector` GeoJSON. **Public domain**
  ([naturalearthdata.com](https://www.naturalearthdata.com/)).
- **Processing:** Antarctica removed (no indicator geo data maps to it);
  properties trimmed to the code and name (plus `ISO_A2`/`NAME` aliases for the
  renderer); coordinates rounded to 2 decimals with duplicate points removed.
  France, Norway and Kosovo get their ISO codes from Natural Earth’s
  `ISO_A2_EH` field (the `ISO_A2` field is `-99` for them); N. Cyprus and
  Somaliland have no ISO code and carry `null`, so they draw neutrally.
- **Coverage:** 176 features, 174 with an ISO code — every country that appears
  in the 110m dataset. Microstates and tiny islands absent from 1:110m (e.g.
  Singapore, Malta, Monaco) have no polygon; their counts still appear in lists
  and country facets.

Feature schema (intentionally small):

```json
{
  "type": "Feature",
  "properties": { "code": "DE", "name": "Germany", "ISO_A2": "DE", "NAME": "Germany" },
  "geometry": { "type": "MultiPolygon", "coordinates": [[[[8.71, 54.9], "..."]]] }
}
```

The UI fetches the file once, projects it to SVG with an equirectangular
projection (`src/utils/geo.ts`) and renders it inline; there are **no map tiles,
CDNs or API keys**. Missing/failed fetches fall back to a coarse inline outline,
so the dashboard never breaks.

---

## 7. Attribution

- Natural Earth — public-domain map geometry (credited as good practice).
- Manrope — SIL OFL 1.1, outlined wordmark only; no font software redistributed.
- DB-IP Lite and threat-intel feed licenses are attributed per source in the
  dataset metadata and in [docs/SOURCES.md](SOURCES.md).

Full details: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

---

## 8. Quick checks

- Favicon shows the paper tile + mark at 16 px; tab title reads “Pig IOC”.
- Header lockup on paper and on ink (light/dark themes) — no asset swap needed.
- `og.png` renders the mark, “Pig IOC” and the one-line descriptor only.
- `npm run typecheck` covers the icon components; icons render no network
  requests and inherit text colour.
- Manifest validates: name/short_name, `start_url: "./"`, standalone, 192/512
  icons marked `any` **and** `maskable`.
