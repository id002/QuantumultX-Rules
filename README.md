# QuantumultX-Rules

Automated cloud compiler producing clean, deduplicated, conflict-resolved **native Quantumult X (`opt-parser=false`)** filter lists from active open-source rule repositories.

## Design Highlights

- **Zero Parser Overhead**: Every published `.list` file on the `release` branch uses pure Quantumult X native directives (`host`, `host-suffix`, `host-keyword`, `ip-cidr`, `ip6-cidr`, `ip-asn`, `geoip`) with `opt-parser=false`.
- **Strict Domain-Before-IP Separation**: Domain bundles (`DirectFix`, `AI`, `Reject`, `Google`, `Apple`, `Streaming`, `Proxy`, `ChinaDomain`) contain zero IP rules so unmatched domain queries never trigger premature local DNS lookups. All IP/ASN/GeoIP rules are isolated into dedicated bottom-layer bundles (`RejectIP`, `AIIP`, `TelegramIP`, `ChinaIP`).
- **Deterministic Conflict Resolution**: Rules are deduplicated and conflict-resolved in strict top-to-bottom priority order without unsafe blind parent/child suffix pruning.
- **Safety Circuit Breakers & Golden Tests**: Every scheduled build runs sequential-match golden tests, bundle purity checks, minimum volume floors, and percentage delta breakers against the previous release; any failure aborts publication and preserves the last known good `release` snapshot.

## Published Bundles (`release` branch)

Base Raw URL: `https://raw.githubusercontent.com/id002/QuantumultX-Rules/release/`

| Order | File | Default Policy | Suggested Interval | Description |
| ---: | --- | --- | ---: | --- |
| 1 | `DirectFix.list` | `direct` | `86400` | Personal direct overrides + curated CN anti-false-positive list |
| 2 | `AI.list` | `AI` | `604800` | Personal AI overrides + `MetaCubeX/category-ai-!cn` |
| 3 | `Reject.list` | `reject` | `86400` | `anti-AD` + `AWAvenue` + personal trackers (protected domains stripped) |
| 4 | `Google.list` | `Google` | `604800` | `MetaCubeX/youtube` + `google` + curated Google unbreak |
| 5 | `Apple.list` | `Apple` | `604800` | `MetaCubeX/apple` |
| 6 | `Streaming.list` | `Streaming` | `604800` | `MetaCubeX/netflix` + `disney` + `tiktok` + `spotify` |
| 7 | `Proxy.list` | `PROXY` | `604800` | `MetaCubeX/telegram` + `github` + `geolocation-!cn` + personal proxy |
| 8 | `ChinaDomain.list` | `direct` | `604800` | `MetaCubeX/cn` + `microsoft` (Copilot stripped to `AI.list`) |
| 9 | `RejectIP.list` | `reject` | `86400` | Ad-blocking IP CIDRs extracted from `AWAvenue` |
| 10 | `AIIP.list` | `AI` | `604800` | Dedicated AI service IP CIDRs |
| 11 | `TelegramIP.list` | `PROXY` | `604800` | `MetaCubeX/geoip/telegram` |
| 12 | `ChinaIP.list` | `direct` | `604800` | `MetaCubeX/geoip/cn` + `VirgilClyne/ASN.China` + trailing `geoip, cn` |

## Mihomo / Clash Verge Rev Native Rule-Providers (`release/clash/`)

Compiled from the exact same deduplicated and golden-tested dataset, emitted in optimal Mihomo `format: text` structures (`behavior: domain` trie, `behavior: ipcidr` radix tree, and `behavior: classical` for keywords/ASN):

- Domain (`behavior: domain`): `clash/DirectFix.list`, `clash/AI.list`, `clash/Reject.list`, `clash/Google.list`, `clash/Apple.list`, `clash/Streaming.list`, `clash/Proxy.list`, `clash/ChinaDomain.list`
- Keyword (`behavior: classical`): `clash/RejectKeyword.list`
- IP CIDR (`behavior: ipcidr`): `clash/RejectIP.list`, `clash/AIIP.list`, `clash/TelegramIP.list`, `clash/ChinaIP.list`
- ASN (`behavior: classical`): `clash/ChinaASN.list`

## Shadowrocket Native Rule-Sets (`release/shadowrocket/`)

Compiled from the exact same deduplicated and golden-tested dataset in standard Shadowrocket `RULE-SET` syntax (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`/`IP-CIDR6` with `no-resolve`):

- Domain (8 bundles): `shadowrocket/DirectFix.list`, `shadowrocket/AI.list`, `shadowrocket/Reject.list`, `shadowrocket/Google.list`, `shadowrocket/Apple.list`, `shadowrocket/Streaming.list`, `shadowrocket/Proxy.list`, `shadowrocket/ChinaDomain.list`
- IP CIDR (4 bundles, all with `no-resolve`): `shadowrocket/RejectIP.list`, `shadowrocket/AIIP.list`, `shadowrocket/TelegramIP.list`, `shadowrocket/ChinaIP.list`

## License & Attribution

This compiler and aggregated distribution are licensed under **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](./LICENSE) and [UPSTREAM_LICENSES.md](./UPSTREAM_LICENSES.md) for full upstream credits and licenses.
