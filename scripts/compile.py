#!/usr/bin/env python3
"""
Quantumult X Native Filter Compiler (Zero External Dependencies)

Features:
  1. Fetches active open-source rule sources + personal override lists.
  2. Normalizes all entries into strict Quantumult X native syntax (opt-parser=false):
     host, host-suffix, host-keyword, ip-cidr, ip6-cidr, ip-asn, geoip.
  3. Strictly separates pure-domain bundles (top) from IP/ASN/GeoIP bundles (bottom)
     so domain traffic never triggers premature local DNS lookups.
  4. Performs safe exact deduplication and deterministic priority-based conflict
     resolution WITHOUT unsafe blind parent/child suffix pruning.
  5. Runs sequential-match golden tests (simulating QX match-optimization OFF),
     volume/ratio circuit breakers, upstream archive health checks, and smart
     timestamps (preserving previous # Updated header when bundle body is unchanged).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SOURCES_PATH = ROOT / "config" / "sources.json"
GOLDEN_PATH = ROOT / "config" / "golden_tests.json"

DOMAIN_TYPES = ("host", "host-suffix", "host-keyword")
IP_TYPES = ("ip-cidr", "ip6-cidr", "ip-asn", "geoip")

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
TLD_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_LOCAL_TLDS = frozenset({"local", "localhost", "localdomain", "arpa", "internal", "lan", "home", "invalid", "example", "test"})
# Bare single-label TLD host-suffix rules match an entire TLD, so they are
# only allowed where explicitly whitelisted: ChinaDomain may carry .cn
# (WeChat qpic/qlogo direct). Any other bare TLD in any bundle is dropped.
ALLOWED_BARE_TLDS = frozenset({"cn"})
ALLOWED_BARE_TLD_BUNDLE = "ChinaDomain"
EXPECTED_CLASH_KEYS = frozenset(
    {
        "DirectFix",
        "AI",
        "Reject",
        "RejectKeyword",
        "Google",
        "Apple",
        "Streaming",
        "Proxy",
        "ChinaDomain",
        "RejectIP",
        "AIIP",
        "TelegramIP",
        "ChinaIP",
        "ChinaASN",
    }
)
EXPECTED_SHADOWROCKET_KEYS = frozenset(
    {
        "DirectFix",
        "AI",
        "Reject",
        "Google",
        "Apple",
        "Streaming",
        "Proxy",
        "ChinaDomain",
        "RejectIP",
        "AIIP",
        "TelegramIP",
        "ChinaIP",
    }
)
KEYWORD_RE = re.compile(r"^[a-z0-9._-]+$")
UPDATED_RE = re.compile(r"^#\s*Updated:\s*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{2}:\d{2}$")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")


def now_cst_timestamp() -> str:
    tz = datetime.timezone(datetime.timedelta(hours=8))
    return datetime.datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S +08:00")


def fetch_text(url: str, cache: dict[str, str], timeout: int = 45) -> str:
    if url in cache:
        return cache[url]
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "QX-Rules-Compiler/1.0 (+https://github.com/id002/QuantumultX-Rules)",
            "Accept": "text/plain, */*",
        },
    )
    last_err: Exception | None = None
    backoff = (2, 5, 10, 15)
    for attempt in range(1, 6):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if getattr(resp, "status", 200) != 200:
                    raise RuntimeError(f"HTTP {resp.status} for {url}")
                data = resp.read().decode("utf-8", errors="replace")
                if not data.strip():
                    raise RuntimeError(f"Empty response body for {url}")
                cache[url] = data
                return data
        except Exception as exc:
            last_err = exc
            if attempt == 5:
                raise RuntimeError(f"Failed to fetch {url} after 5 attempts: {last_err}") from exc
            time.sleep(backoff[attempt - 1])
    raise RuntimeError(f"Unreachable fetch error for {url}")


def clean_inline_comment(line: str) -> str:
    for marker in (" //", "\t//", " #", "\t#"):
        idx = line.find(marker)
        if idx >= 0:
            line = line[:idx]
    return line.strip()


def is_valid_domain(dom: str, allow_tld: bool = False) -> bool:
    if not dom or len(dom) > 253:
        return False
    if DOMAIN_RE.match(dom):
        return True
    if allow_tld and "." not in dom and dom not in RESERVED_LOCAL_TLDS and TLD_RE.match(dom):
        return True
    return False


def is_valid_keyword(kw: str) -> bool:
    if not kw or len(kw) < 3 or len(kw) > 128:
        return False
    if not KEYWORD_RE.match(kw):
        return False
    if sum(1 for c in kw if c.isalnum()) < 2:
        return False
    return True


def parse_cidr(raw: str) -> tuple[str, str] | None:
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return None
    rtype = "ip-cidr" if net.version == 4 else "ip6-cidr"
    return rtype, str(net)


def parse_source_entries(
    src: dict[str, Any],
    cfg: dict[str, Any],
    cache: dict[str, str],
    want_kind: str,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Return normalized (rtype, value) entries matching want_kind ('domain' or 'ip')."""
    entries: list[tuple[str, str]] = []
    stats = {
        "parsed": 0,
        "skipped_other_kind": 0,
        "skipped_invalid": 0,
        "skipped_policy": 0,
        "skipped_excluded_asn": 0,
    }

    if "builtin" in src:
        for rtype, val in cfg[src["builtin"]]:
            rt = rtype.strip().lower()
            v = val.strip().lower()
            if want_kind == "domain" and rt in DOMAIN_TYPES:
                entries.append((rt, v))
                stats["parsed"] += 1
        return entries, stats

    raw_text = fetch_text(src["url"], cache)
    fmt = src["format"]
    only_policies = {p.lower() for p in src.get("only_policies", [])}
    asn_exclude = {str(a).strip() for a in src.get("asn_exclude", [])}

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        line = clean_inline_comment(line)
        if not line:
            continue

        rt = ""
        val = ""

        if fmt == "meta":
            if line.startswith("+."):
                rt, val = "host-suffix", line[2:].strip().lower().rstrip(".")
            elif "*" in line or "/" in line:
                stats["skipped_invalid"] += 1
                continue
            else:
                rt, val = "host", line.strip().lower().rstrip(".")

        elif fmt == "meta-ip":
            parsed = parse_cidr(line)
            if not parsed:
                stats["skipped_invalid"] += 1
                continue
            rt, val = parsed

        elif fmt == "asn":
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2 or parts[0].upper() != "IP-ASN":
                stats["skipped_invalid"] += 1
                continue
            asn_num = parts[1]
            if not asn_num.isdigit():
                stats["skipped_invalid"] += 1
                continue
            rt, val = "ip-asn", asn_num

        elif fmt in ("qx", "surge"):
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2:
                stats["skipped_invalid"] += 1
                continue
            raw_type = parts[0].upper()
            raw_val = parts[1].strip()
            raw_pol = parts[2].strip().lower() if len(parts) >= 3 else ""

            if only_policies and raw_pol not in only_policies:
                stats["skipped_policy"] += 1
                continue

            type_map = {
                "HOST": "host",
                "DOMAIN": "host",
                "HOST-SUFFIX": "host-suffix",
                "DOMAIN-SUFFIX": "host-suffix",
                "HOST-KEYWORD": "host-keyword",
                "DOMAIN-KEYWORD": "host-keyword",
                "IP-CIDR": "ip-cidr",
                "IP-CIDR6": "ip6-cidr",
                "IP6-CIDR": "ip6-cidr",
                "IP-ASN": "ip-asn",
                "GEOIP": "geoip",
            }
            if raw_type not in type_map:
                stats["skipped_invalid"] += 1
                continue
            rt = type_map[raw_type]
            if rt in ("ip-cidr", "ip6-cidr"):
                parsed = parse_cidr(raw_val)
                if not parsed:
                    stats["skipped_invalid"] += 1
                    continue
                rt, val = parsed
            elif rt == "ip-asn":
                if not raw_val.isdigit():
                    stats["skipped_invalid"] += 1
                    continue
                val = raw_val
            elif rt == "geoip":
                val = raw_val.lower()
            elif rt == "host-keyword":
                val = raw_val.lower()
            else:
                val = raw_val.lower().rstrip(".")
        else:
            raise ValueError(f"Unsupported format: {fmt}")

        # Validate & route by kind
        if rt in DOMAIN_TYPES:
            if rt == "host" and not is_valid_domain(val, allow_tld=False):
                stats["skipped_invalid"] += 1
                continue
            if rt == "host-suffix" and not is_valid_domain(val, allow_tld=True):
                stats["skipped_invalid"] += 1
                continue
            if rt == "host-keyword" and not is_valid_keyword(val):
                stats["skipped_invalid"] += 1
                continue
            if want_kind != "domain":
                stats["skipped_other_kind"] += 1
                continue
        elif rt in IP_TYPES:
            if rt == "ip-asn" and val in asn_exclude:
                stats["skipped_excluded_asn"] += 1
                continue
            if want_kind != "ip":
                stats["skipped_other_kind"] += 1
                continue
        else:
            stats["skipped_invalid"] += 1
            continue

        entries.append((rt, val))
        stats["parsed"] += 1

    return entries, stats


def domain_covered_by_suffixes(domain: str, suffixes: set[str]) -> str | None:
    """Return matching suffix if domain equals or is a subdomain of any suffix in suffixes."""
    parts = domain.split(".")
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        if cand in suffixes:
            return cand
    return None


def compile_bundles(
    cfg: dict[str, Any],
    cache: dict[str, str],
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str], list[str], dict[str, Any]]:
    """Compile all domain and IP bundles with deterministic priority conflict resolution."""
    compiled: dict[str, list[tuple[str, str]]] = {}
    bundle_policy: dict[str, str] = {}
    conflict_log: list[str] = []
    source_stats: dict[str, Any] = {}

    # Track already-claimed rules by higher-priority bundles
    claimed_exact: dict[tuple[str, str], str] = {}
    # High-priority protection sets (DirectFix + AI) that Reject must never shadow/duplicate
    protected_exact_hosts: set[str] = set()
    protected_suffixes: set[str] = set()
    never_block_domains = {d.strip().lower() for d in cfg.get("reject_never_block_domains", [])}

    # Pre-collect curated Google unbreak hosts/suffixes so Reject never blocks them
    for rt, val in cfg.get("curated_google_unbreak", []):
        v = val.strip().lower()
        never_block_domains.add(v)

    # 1. Domain bundles in strict sequential priority order
    for b in cfg["domain_bundles"]:
        name = b["name"]
        policy = b["policy"]
        bundle_policy[name] = policy
        raw_entries: list[tuple[str, str]] = []
        source_stats[name] = {}

        # Optional deferred-to-later domain set (e.g. Microsoft regular domains deferred from geolocation-!cn to ChinaDomain)
        deferred_keys: set[tuple[str, str]] = set()
        deferred_suffixes: set[str] = set()
        for dsrc in b.get("defer_source_to_later", []):
            d_ents, _ = parse_source_entries(dsrc, cfg, cache, want_kind="domain")
            deferred_keys.update(d_ents)
            for drt, dval in d_ents:
                if drt == "host-suffix":
                    deferred_suffixes.add(dval)

        for src in b["sources"]:
            ents, st = parse_source_entries(src, cfg, cache, want_kind="domain")
            if src.get("apply_defer") and (deferred_keys or deferred_suffixes):
                before_n = len(ents)
                ents = [
                    e
                    for e in ents
                    if e not in deferred_keys
                    and not (
                        e[0] in ("host", "host-suffix")
                        and domain_covered_by_suffixes(e[1], deferred_suffixes) is not None
                    )
                ]
                st["deferred_to_later"] = before_n - len(ents)
            source_stats[name][src["id"]] = st
            raw_entries.extend(ents)

        seen_in_bundle: set[tuple[str, str]] = set()
        kept: list[tuple[str, str]] = []
        removed_same_dup = 0
        removed_higher_exact = 0
        removed_protected = 0

        for rt, val in raw_entries:
            key = (rt, val)
            if key in seen_in_bundle:
                removed_same_dup += 1
                continue
            seen_in_bundle.add(key)

            # Drop exact duplicates already owned by a higher-priority bundle
            if key in claimed_exact:
                removed_higher_exact += 1
                if len(conflict_log) < 500 or name in ("DirectFix", "AI", "Reject", "Google"):
                    conflict_log.append(
                        f"[DROP-EXACT] {name}({policy}) dropped {rt},{val} -> already owned by {claimed_exact[key]}"
                    )
                continue

            # Bare TLD whitelist: a single-label host-suffix (e.g. com)
            # matches the whole TLD. Only ChinaDomain may keep whitelisted
            # bare TLDs (cn); every other bundle drops them, including
            # Reject and ChinaDomain carrying a non-whitelisted TLD.
            if rt == "host-suffix" and "." not in val:
                if not (name == ALLOWED_BARE_TLD_BUNDLE and val in ALLOWED_BARE_TLDS):
                    removed_protected += 1
                    conflict_log.append(
                        f"[DROP-BARE-TLD] {name} dropped bare TLD host-suffix,{val}"
                    )
                    continue

            # Extra safety for Reject bundle
            if name == "Reject":
                # 1. Never keep a host/host-suffix that matches protected core domains
                if rt in ("host", "host-suffix"):
                    if val in never_block_domains:
                        removed_protected += 1
                        conflict_log.append(
                            f"[DROP-PROTECTED] Reject dropped {rt},{val} -> in reject_never_block_domains"
                        )
                        continue
                    # Do not allow a broad parent suffix in Reject to shadow protected domains
                    # that belong to LOWER-priority bundles (Google/Apple/Streaming/Proxy/ChinaDomain).
                    # Note: exact hosts already in higher-priority DirectFix/AI (e.g. msg.umeng.com)
                    # already match BEFORE Reject, so keeping parent suffix umeng.com in Reject is safe & desired!
                    if rt == "host-suffix":
                        shadowed = [
                            pd for pd in never_block_domains
                            if pd == val or pd.endswith("." + val)
                        ]
                        if shadowed:
                            removed_protected += 1
                            conflict_log.append(
                                f"[DROP-SHADOW] Reject dropped host-suffix,{val} -> would shadow lower-bundle protected {shadowed[0]}"
                            )
                            continue
                    # Drop exact matches or subdomains already fully covered by higher-priority DirectFix/AI
                    if val in protected_exact_hosts or domain_covered_by_suffixes(val, protected_suffixes):
                        removed_protected += 1
                        continue
                elif rt == "host-keyword":
                    all_protected = never_block_domains | protected_exact_hosts | protected_suffixes
                    shadowed_kw = next((pd for pd in all_protected if val in pd), None)
                    if shadowed_kw is not None:
                        removed_protected += 1
                        conflict_log.append(
                            f"[DROP-KEYWORD-SHADOW] Reject dropped host-keyword,{val} -> would shadow protected {shadowed_kw}"
                        )
                        continue

            kept.append(key)
            claimed_exact[key] = f"{name}({policy})"
            if name in ("DirectFix", "AI"):
                if rt == "host":
                    protected_exact_hosts.add(val)
                elif rt == "host-suffix":
                    protected_suffixes.add(val)

        # Deterministic sorting: host first, then host-suffix, then host-keyword (all lexicographic)
        type_rank = {"host": 0, "host-suffix": 1, "host-keyword": 2}
        kept.sort(key=lambda item: (type_rank.get(item[0], 9), item[1]))
        compiled[name] = kept
        source_stats[name]["_summary"] = {
            "final_count": len(kept),
            "removed_same_dup": removed_same_dup,
            "removed_higher_exact": removed_higher_exact,
            "removed_protected": removed_protected,
        }

    # 2. IP/ASN/GeoIP bundles in strict sequential priority order (all AFTER domain bundles)
    claimed_ip: dict[tuple[str, str], str] = {}
    for b in cfg["ip_bundles"]:
        name = b["name"]
        policy = b["policy"]
        bundle_policy[name] = policy
        raw_entries = []
        source_stats[name] = {}

        for src in b["sources"]:
            ents, st = parse_source_entries(src, cfg, cache, want_kind="ip")
            source_stats[name][src["id"]] = st
            raw_entries.extend(ents)

        seen_in_bundle = set()
        kept = []
        removed_same_dup = 0
        removed_higher_exact = 0

        for rt, val in raw_entries:
            key = (rt, val)
            if key in seen_in_bundle:
                removed_same_dup += 1
                continue
            seen_in_bundle.add(key)

            if key in claimed_ip:
                removed_higher_exact += 1
                conflict_log.append(
                    f"[DROP-IP-EXACT] {name}({policy}) dropped {rt},{val} -> already owned by {claimed_ip[key]}"
                )
                continue

            kept.append(key)
            claimed_ip[key] = f"{name}({policy})"

        # Deterministic sort: ip-cidr -> ip6-cidr -> ip-asn -> geoip
        ip_rank = {"ip-cidr": 0, "ip6-cidr": 1, "ip-asn": 2, "geoip": 3}
        kept.sort(key=lambda item: (ip_rank.get(item[0], 9), item[1]))

        if b.get("append_geoip_cn"):
            kept.append(("geoip", "cn"))

        compiled[name] = kept
        source_stats[name]["_summary"] = {
            "final_count": len(kept),
            "removed_same_dup": removed_same_dup,
            "removed_higher_exact": removed_higher_exact,
        }

    return compiled, bundle_policy, conflict_log, source_stats


def match_domain_sequential(
    domain: str,
    domain_bundle_order: list[str],
    compiled: dict[str, list[tuple[str, str]]],
    bundle_policy: dict[str, str],
) -> tuple[str | None, str | None, str | None]:
    """Simulate Quantumult X strict top-to-bottom matching (match-optimization OFF)."""
    d = domain.lower().rstrip(".")
    parts = d.split(".")
    cand_suffixes = {".".join(parts[i:]) for i in range(len(parts))}

    for bname in domain_bundle_order:
        hosts: set[str] = set()
        suffixes: set[str] = set()
        keywords: list[str] = []
        for rt, val in compiled[bname]:
            if rt == "host":
                hosts.add(val)
            elif rt == "host-suffix":
                suffixes.add(val)
            elif rt == "host-keyword":
                keywords.append(val)
        if d in hosts:
            return bname, bundle_policy[bname], f"host,{d}"
        for s in cand_suffixes:
            if s in suffixes:
                return bname, bundle_policy[bname], f"host-suffix,{s}"
        for kw in keywords:
            if kw in d:
                return bname, bundle_policy[bname], f"host-keyword,{kw}"
    return None, None, None


def match_ip_sequential(
    ip_str: str,
    ip_bundle_order: list[str],
    compiled: dict[str, list[tuple[str, str]]],
    bundle_policy: dict[str, str],
) -> tuple[str | None, str | None, str | None]:
    addr = ipaddress.ip_address(ip_str)
    for bname in ip_bundle_order:
        for rt, val in compiled[bname]:
            if (rt == "ip-cidr" and addr.version == 4) or (rt == "ip6-cidr" and addr.version == 6):
                if addr in ipaddress.ip_network(val, strict=False):
                    return bname, bundle_policy[bname], f"{rt},{val}"
    return None, None, None


def run_golden_tests(
    cfg: dict[str, Any],
    golden: dict[str, Any],
    compiled: dict[str, list[tuple[str, str]]],
    bundle_policy: dict[str, str],
) -> list[str]:
    failures: list[str] = []

    # Invariant: no compiled bundle may contain a non-whitelisted bare TLD.
    for bname, rules in compiled.items():
        for rt, val in rules:
            if rt == "host-suffix" and "." not in val:
                if not (bname == ALLOWED_BARE_TLD_BUNDLE and val in ALLOWED_BARE_TLDS):
                    failures.append(
                        f"BARE-TLD FAIL: {bname} contains host-suffix,{val}"
                    )

    # Synthetic compile-layer regression test: a fake upstream carrying
    # host-suffix,com must not survive compilation in any bundle, while
    # host-suffix,cn in ChinaDomain must be preserved.
    fake_cfg: dict[str, Any] = {
        "domain_bundles": [
            {
                "name": "Proxy",
                "policy": "proxy",
                "sources": [{"id": "fake-proxy", "url": "fake://proxy", "format": "qx"}],
            },
            {
                "name": "ChinaDomain",
                "policy": "direct",
                "sources": [{"id": "fake-cn", "url": "fake://cn", "format": "qx"}],
            },
        ],
        "ip_bundles": [],
    }
    fake_cache = {
        "fake://proxy": "host-suffix, com, proxy\nhost-suffix, example.com, proxy\n",
        "fake://cn": "host-suffix, cn, direct\nhost-suffix, hk, direct\n",
    }
    fake_compiled, _, _, _ = compile_bundles(fake_cfg, fake_cache)
    if ("host-suffix", "com") in fake_compiled.get("Proxy", []):
        failures.append("BARE-TLD FAIL: synthetic host-suffix,com survived in Proxy")
    if ("host-suffix", "hk") in fake_compiled.get("ChinaDomain", []):
        failures.append("BARE-TLD FAIL: synthetic host-suffix,hk survived in ChinaDomain")
    if ("host-suffix", "cn") not in fake_compiled.get("ChinaDomain", []):
        failures.append("BARE-TLD FAIL: synthetic host-suffix,cn missing from ChinaDomain")

    # Synthetic compile-layer regression test for host-keyword validation and Reject shadow protection
    fake_kw_cfg: dict[str, Any] = {
        "reject_never_block_domains": ["google.com", "apple.com"],
        "domain_bundles": [
            {
                "name": "DirectFix",
                "policy": "direct",
                "sources": [{"id": "fake-df", "url": "fake://df", "format": "qx"}],
            },
            {
                "name": "Reject",
                "policy": "reject",
                "sources": [{"id": "fake-rej", "url": "fake://rej", "format": "qx"}],
            },
        ],
        "ip_bundles": [],
    }
    fake_kw_cache = {
        "fake://df": "host, id6.me, direct\n",
        "fake://rej": (
            "host-keyword, google, reject\n"
            "host-keyword, id6, reject\n"
            "host-keyword, ab, reject\n"
            "host-keyword, ..., reject\n"
            "host-keyword, adtracktest, reject\n"
        ),
    }
    fake_kw_compiled, _, _, _ = compile_bundles(fake_kw_cfg, fake_kw_cache)
    fake_rej_rules = fake_kw_compiled.get("Reject", [])
    for bad_kw in ("google", "id6", "ab", "..."):
        if ("host-keyword", bad_kw) in fake_rej_rules:
            failures.append(f"KEYWORD-GUARD FAIL: synthetic host-keyword,{bad_kw} survived in Reject")
    if ("host-keyword", "adtracktest") not in fake_rej_rules:
        failures.append("KEYWORD-GUARD FAIL: valid synthetic host-keyword,adtracktest missing from Reject")

    # Invariant: ChinaIP must end with geoip,cn and exclude Tencent Cloud International AS132203
    china_ip_rules = compiled.get("ChinaIP", [])
    if not china_ip_rules or china_ip_rules[-1] != ("geoip", "cn"):
        failures.append("CHINA-IP FAIL: ChinaIP bundle does not end with ('geoip', 'cn')")
    if ("ip-asn", "132203") in china_ip_rules:
        failures.append("CHINA-ASN FAIL: Tencent Cloud International AS132203 survived in ChinaIP")

    domain_order = [b["name"] for b in cfg["domain_bundles"]]
    ip_order = [b["name"] for b in cfg["ip_bundles"]]

    # Pre-build fast index per domain bundle for speed
    domain_index: dict[str, tuple[set[str], set[str], list[str]]] = {}
    for bname in domain_order:
        hs, ss, kws = set(), set(), []
        for rt, val in compiled[bname]:
            if rt == "host":
                hs.add(val)
            elif rt == "host-suffix":
                ss.add(val)
            elif rt == "host-keyword":
                kws.append(val)
        domain_index[bname] = (hs, ss, kws)

    for case in golden.get("domain_tests", []):
        target = case["target"].lower()
        parts = target.split(".")
        cand_suffixes = [".".join(parts[i:]) for i in range(len(parts))]
        got_bundle = None
        got_policy = None
        got_rule = None
        for bname in domain_order:
            hs, ss, kws = domain_index[bname]
            if target in hs:
                got_bundle, got_policy, got_rule = bname, bundle_policy[bname], f"host,{target}"
                break
            hit_s = next((s for s in cand_suffixes if s in ss), None)
            if hit_s:
                got_bundle, got_policy, got_rule = bname, bundle_policy[bname], f"host-suffix,{hit_s}"
                break
            hit_k = next((k for k in kws if k in target), None)
            if hit_k:
                got_bundle, got_policy, got_rule = bname, bundle_policy[bname], f"host-keyword,{hit_k}"
                break

        if got_bundle != case["expected_bundle"] or got_policy != case["expected_policy"]:
            failures.append(
                f"DOMAIN FAIL [{target}] ({case.get('note', '')}): "
                f"expected {case['expected_bundle']}({case['expected_policy']}), "
                f"got {got_bundle}({got_policy}) via {got_rule}"
            )

    for case in golden.get("ip_tests", []):
        target = case["target"]
        got_bundle, got_policy, got_rule = match_ip_sequential(target, ip_order, compiled, bundle_policy)
        if got_bundle != case["expected_bundle"] or got_policy != case["expected_policy"]:
            failures.append(
                f"IP FAIL [{target}] ({case.get('note', '')}): "
                f"expected {case['expected_bundle']}({case['expected_policy']}), "
                f"got {got_bundle}({got_policy}) via {got_rule}"
            )

    return failures


def check_circuit_breakers(
    cfg: dict[str, Any],
    compiled: dict[str, list[tuple[str, str]]],
    prev_manifest: dict[str, Any] | None,
    force: bool,
) -> list[str]:
    errors: list[str] = []
    all_bundles = cfg["domain_bundles"] + cfg["ip_bundles"]

    # Purity & Mihomo 14-provider contract assertions
    for b in cfg["domain_bundles"]:
        bad_ip = [r for r in compiled[b["name"]] if r[0] in IP_TYPES]
        if bad_ip:
            errors.append(f"PURITY FAIL: domain bundle {b['name']} contains IP rules: {bad_ip[:3]}")
        if b["name"] != "Reject":
            bad_kw = [r for r in compiled[b["name"]] if r[0] == "host-keyword"]
            if bad_kw:
                errors.append(
                    f"CONTRACT FAIL: domain bundle {b['name']} contains host-keyword {bad_kw[:3]} "
                    "(Mihomo 14-provider contract only binds RejectKeyword; use host/host-suffix or update build-clash.py)"
                )
    for b in cfg["ip_bundles"]:
        if b["name"] != "ChinaIP":
            bad_asn = [r for r in compiled[b["name"]] if r[0] == "ip-asn"]
            if bad_asn:
                errors.append(
                    f"CONTRACT FAIL: IP bundle {b['name']} contains ip-asn {bad_asn[:3]} "
                    "(Mihomo 14-provider contract only binds ChinaASN)"
                )

    # Minimum thresholds & delta ratio against previous release
    prev_counts = (prev_manifest or {}).get("bundles", {})
    for b in all_bundles:
        name = b["name"]
        cnt = len(compiled[name])
        if cnt < b["min_rules"]:
            errors.append(f"MIN_RULES FAIL: {name} has {cnt} rules (< min {b['min_rules']})")
            continue
        if not force and name in prev_counts:
            old_cnt = prev_counts[name].get("count", 0)
            if old_cnt >= 50:
                drop_ratio = (old_cnt - cnt) / old_cnt
                grow_ratio = (cnt - old_cnt) / old_cnt
                if drop_ratio > 0.30:
                    errors.append(
                        f"DROP_BREAKER FAIL: {name} dropped {drop_ratio:.1%} ({old_cnt} -> {cnt}); pass --force to override"
                    )
                if grow_ratio > 2.00:
                    errors.append(
                        f"GROW_BREAKER FAIL: {name} grew {grow_ratio:.1%} ({old_cnt} -> {cnt}); pass --force to override"
                    )

    return errors


def check_upstream_health(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    results: list[dict[str, Any]] = []
    headers = {"User-Agent": "QX-Rules-Compiler/1.0", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    for item in cfg.get("upstream_repos", []):
        repo = item["repo"]
        url = f"https://api.github.com/repos/{repo}"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                results.append(
                    {
                        "repo": repo,
                        "license": item["license"],
                        "archived": bool(data.get("archived")),
                        "pushed_at": (data.get("pushed_at") or "")[:19],
                        "status": "ARCHIVED_WARN" if data.get("archived") else "OK",
                    }
                )
        except Exception as exc:
            results.append(
                {
                    "repo": repo,
                    "license": item["license"],
                    "archived": None,
                    "pushed_at": "unknown",
                    "status": f"CHECK_SKIPPED ({type(exc).__name__})",
                }
            )
    return results


def read_prev_header_and_body(path: Path) -> tuple[str | None, str]:
    if not path.exists():
        return None, ""
    txt = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    first, _, rest = txt.partition("\n")
    if UPDATED_RE.match(first.strip()):
        return first.strip(), rest
    return None, txt


def write_clash_outputs(
    cfg: dict[str, Any],
    compiled: dict[str, list[tuple[str, str]]],
    prev_dir: Path | None,
    out_dir: Path,
    now_ts: str,
    changed_files: list[str],
) -> dict[str, Any]:
    """Emit native Mihomo / Clash Verge Rev text rule-providers alongside QX lists."""
    clash_dir = out_dir / "clash"
    clash_dir.mkdir(parents=True, exist_ok=True)
    prev_clash_dir = (prev_dir / "clash") if prev_dir else None
    clash_manifest: dict[str, Any] = {}

    def emit(key: str, fname: str, behavior: str, lines: list[str]) -> None:
        body = ("\n".join(lines) + "\n") if lines else ""
        if CJK_RE.search(body):
            raise RuntimeError(f"Non-ASCII CJK characters detected in clash output clash/{fname}")
        prev_header, prev_body = (None, "")
        if prev_clash_dir:
            prev_header, prev_body = read_prev_header_and_body(prev_clash_dir / fname)
        if prev_header and prev_body == body:
            header = prev_header
            ts_status = "unchanged"
        else:
            header = f"# Updated: {now_ts}"
            ts_status = "updated"
            changed_files.append(f"clash/{fname}")
        full_bytes = (header + "\n" + body).encode("utf-8")
        (clash_dir / fname).write_bytes(full_bytes)
        clash_manifest[key] = {
            "file": f"clash/{fname}",
            "behavior": behavior,
            "format": "text",
            "count": len(lines),
            "bytes": len(full_bytes),
            "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
            "updated_header": header,
            "status": ts_status,
        }

    for b in cfg["domain_bundles"]:
        name = b["name"]
        fname = b["file"]
        dom_lines: list[str] = []
        kw_lines: list[str] = []
        for rt, val in compiled[name]:
            if rt == "host":
                dom_lines.append(val)
            elif rt == "host-suffix":
                dom_lines.append(f"+.{val}")
            elif rt == "host-keyword":
                kw_lines.append(f"DOMAIN-KEYWORD,{val}")
        emit(name, fname, "domain", dom_lines)
        if name == "Reject" or kw_lines:
            kw_key = f"{name}Keyword"
            kw_fname = f"{kw_key}.list"
            emit(kw_key, kw_fname, "classical", kw_lines)

    for b in cfg["ip_bundles"]:
        name = b["name"]
        fname = b["file"]
        cidr_lines: list[str] = []
        asn_lines: list[str] = []
        for rt, val in compiled[name]:
            if rt in ("ip-cidr", "ip6-cidr"):
                cidr_lines.append(val)
            elif rt == "ip-asn":
                asn_lines.append(f"IP-ASN,{val}")
            # Note: trailing geoip, cn is represented natively as GEOIP,CN,DIRECT in Mihomo rules
        emit(name, fname, "ipcidr", cidr_lines)
        if name == "ChinaIP" or asn_lines:
            asn_key = "ChinaASN" if name == "ChinaIP" else f"{name}ASN"
            emit(asn_key, f"{asn_key}.list", "classical", asn_lines)

    actual_keys = set(clash_manifest.keys())
    if actual_keys != EXPECTED_CLASH_KEYS:
        raise RuntimeError(
            f"Mihomo 14-provider contract mismatch: expected {sorted(EXPECTED_CLASH_KEYS)}, got {sorted(actual_keys)}"
        )

    return clash_manifest


def write_shadowrocket_outputs(
    cfg: dict[str, Any],
    compiled: dict[str, list[tuple[str, str]]],
    prev_dir: Path | None,
    out_dir: Path,
    now_ts: str,
    changed_files: list[str],
) -> dict[str, Any]:
    """Emit native Shadowrocket RULE-SET lists (DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR[6],no-resolve)."""
    sr_dir = out_dir / "shadowrocket"
    sr_dir.mkdir(parents=True, exist_ok=True)
    prev_sr_dir = (prev_dir / "shadowrocket") if prev_dir else None
    sr_manifest: dict[str, Any] = {}

    def emit(key: str, fname: str, kind: str, lines: list[str]) -> None:
        body = ("\n".join(lines) + "\n") if lines else ""
        if CJK_RE.search(body):
            raise RuntimeError(f"Non-ASCII CJK characters detected in shadowrocket output shadowrocket/{fname}")
        prev_header, prev_body = (None, "")
        if prev_sr_dir:
            prev_header, prev_body = read_prev_header_and_body(prev_sr_dir / fname)
        if prev_header and prev_body == body:
            header = prev_header
            ts_status = "unchanged"
        else:
            header = f"# Updated: {now_ts}"
            ts_status = "updated"
            changed_files.append(f"shadowrocket/{fname}")
        full_bytes = (header + "\n" + body).encode("utf-8")
        (sr_dir / fname).write_bytes(full_bytes)
        sr_manifest[key] = {
            "file": f"shadowrocket/{fname}",
            "kind": kind,
            "count": len(lines),
            "bytes": len(full_bytes),
            "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
            "updated_header": header,
            "status": ts_status,
        }

    for b in cfg["domain_bundles"]:
        name = b["name"]
        fname = b["file"]
        sr_lines: list[str] = []
        for rt, val in compiled[name]:
            if rt == "host":
                sr_lines.append(f"DOMAIN,{val}")
            elif rt == "host-suffix":
                sr_lines.append(f"DOMAIN-SUFFIX,{val}")
            elif rt == "host-keyword":
                sr_lines.append(f"DOMAIN-KEYWORD,{val}")
        emit(name, fname, "domain", sr_lines)

    for b in cfg["ip_bundles"]:
        name = b["name"]
        fname = b["file"]
        sr_lines = []
        for rt, val in compiled[name]:
            if rt == "ip-cidr":
                sr_lines.append(f"IP-CIDR,{val},no-resolve")
            elif rt == "ip6-cidr":
                sr_lines.append(f"IP-CIDR6,{val},no-resolve")
            # Note: ip-asn is intentionally omitted so Shadowrocket works out-of-the-box
            # without manual GeoLite2-ASN.mmdb setup; trailing geoip,cn is in .conf as GEOIP,CN,DIRECT.
        emit(name, fname, "ip", sr_lines)

    actual_keys = set(sr_manifest.keys())
    if actual_keys != EXPECTED_SHADOWROCKET_KEYS:
        raise RuntimeError(
            f"Shadowrocket 12-bundle contract mismatch: expected {sorted(EXPECTED_SHADOWROCKET_KEYS)}, got {sorted(actual_keys)}"
        )

    return sr_manifest


def write_outputs(
    cfg: dict[str, Any],
    compiled: dict[str, list[tuple[str, str]]],
    bundle_policy: dict[str, str],
    conflict_log: list[str],
    source_stats: dict[str, Any],
    health: list[dict[str, Any]],
    prev_dir: Path | None,
    out_dir: Path,
    now_ts: str,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    all_bundles = cfg["domain_bundles"] + cfg["ip_bundles"]
    manifest_bundles: dict[str, Any] = {}
    changed_files: list[str] = []

    for b in all_bundles:
        name = b["name"]
        fname = b["file"]
        policy = bundle_policy[name]
        lines = [f"{rt}, {val}, {policy}" for rt, val in compiled[name]]
        body = "\n".join(lines) + "\n"

        if CJK_RE.search(body):
            raise RuntimeError(f"Non-ASCII CJK characters detected in public output {fname}")

        prev_header, prev_body = (None, "")
        if prev_dir:
            prev_header, prev_body = read_prev_header_and_body(prev_dir / fname)

        if prev_header and prev_body == body:
            header = prev_header
            ts_status = "unchanged"
        else:
            header = f"# Updated: {now_ts}"
            ts_status = "updated"
            changed_files.append(fname)

        full_bytes = (header + "\n" + body).encode("utf-8")
        (out_dir / fname).write_bytes(full_bytes)
        manifest_bundles[name] = {
            "file": fname,
            "policy": policy,
            "count": len(lines),
            "bytes": len(full_bytes),
            "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
            "updated_header": header,
            "status": ts_status,
            "stats": source_stats[name]["_summary"],
        }

    clash_bundles = write_clash_outputs(
        cfg=cfg,
        compiled=compiled,
        prev_dir=prev_dir,
        out_dir=out_dir,
        now_ts=now_ts,
        changed_files=changed_files,
    )
    shadowrocket_bundles = write_shadowrocket_outputs(
        cfg=cfg,
        compiled=compiled,
        prev_dir=prev_dir,
        out_dir=out_dir,
        now_ts=now_ts,
        changed_files=changed_files,
    )

    manifest = {
        "compiled_at": now_ts,
        "changed_files": changed_files,
        "bundles": manifest_bundles,
        "clash_bundles": clash_bundles,
        "shadowrocket_bundles": shadowrocket_bundles,
        "upstream_health": health,
    }
    (out_dir / "manifest.json").write_bytes(
        (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    )

    report_lines = [
        f"# Conflict & Build Audit Report ({now_ts})",
        f"# Changed rule files: {', '.join(changed_files) if changed_files else 'none'}",
        "",
        "## Bundle Summary",
    ]
    for name, info in manifest_bundles.items():
        st = info["stats"]
        report_lines.append(
            f"- {info['file']:18s} | {info['count']:7d} rules | {info['bytes']//1024:4d} KB | "
            f"{info['status']:9s} | dup={st['removed_same_dup']} higher={st['removed_higher_exact']} "
            f"protected={st.get('removed_protected', 0)}"
        )
    report_lines.append("")
    report_lines.append("## Upstream Health")
    for h in health:
        report_lines.append(
            f"- {h['repo']:34s} | {h['license']:10s} | pushed={h['pushed_at']} | {h['status']}"
        )
    report_lines.append("")
    report_lines.append(f"## Sample Conflict Resolutions ({len(conflict_log)} logged)")
    report_lines.extend(conflict_log[:300])
    (out_dir / "conflict-report.txt").write_bytes(("\n".join(report_lines) + "\n").encode("utf-8"))

    return manifest


def write_markdown_summary(manifest: dict[str, Any], golden_count: int, path: Path | None) -> str:
    lines = [
        f"### Quantumult X Rules Cloud Build Summary (`{manifest['compiled_at']}`)",
        "",
        f"- **Golden Tests**: PASS ({golden_count} cases verified in strict sequential order)",
        f"- **Changed Bundles**: `{', '.join(manifest['changed_files']) if manifest['changed_files'] else 'None (all unchanged)'}`",
        "",
        "| Bundle | Policy | Rules | Size | Status | Exact Dup | Conflict Dropped | Protected Dropped |",
        "| --- | --- | ---: | ---: | --- | ---: | ---: | ---: |",
    ]
    total = 0
    for info in manifest["bundles"].values():
        st = info["stats"]
        total += info["count"]
        lines.append(
            f"| `{info['file']}` | `{info['policy']}` | {info['count']:,} | {info['bytes']/1024:.1f} KB | "
            f"{info['status']} | {st['removed_same_dup']:,} | {st['removed_higher_exact']:,} | {st.get('removed_protected', 0):,} |"
        )
    lines.append(f"| **Total** | — | **{total:,}** | — | — | — | — | — |")
    lines.append("")
    lines.append("#### Upstream Health")
    lines.append("| Repository | License | Last Pushed (UTC) | Status |")
    lines.append("| --- | --- | --- | --- |")
    for h in manifest["upstream_health"]:
        lines.append(f"| `{h['repo']}` | `{h['license']}` | `{h['pushed_at']}` | {h['status']} |")
    md = "\n".join(lines) + "\n"
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(md.encode("utf-8"))
    return md


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile native Quantumult X rule bundles")
    parser.add_argument("--prev-dir", default="", help="Directory containing previous release files for delta checks")
    parser.add_argument("--out-dir", default=str(ROOT / "dist"), help="Output directory for compiled lists")
    parser.add_argument("--summary-md", default="", help="Optional path to write Markdown job summary")
    parser.add_argument("--force", action="store_true", help="Override percentage delta circuit breakers")
    parser.add_argument("--skip-health", action="store_true", help="Skip GitHub API upstream health check")
    parser.add_argument(
        "--local-personal-dir",
        default="",
        help="Optional local rules/ directory to override id002/QuantumultX/main/rules/* during pre-push dry-run tests",
    )
    args = parser.parse_args()

    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    now_ts = now_cst_timestamp()

    prev_dir = Path(args.prev_dir) if args.prev_dir else None
    prev_manifest = None
    if prev_dir and (prev_dir / "manifest.json").exists():
        prev_manifest = json.loads((prev_dir / "manifest.json").read_text(encoding="utf-8"))

    print(f"[1/5] Fetching and compiling sources at {now_ts} ...")
    cache: dict[str, str] = {}
    if args.local_personal_dir:
        pdir = Path(args.local_personal_dir)
        for fname in ("Direct.list", "AI.list", "Reject.list", "Proxy.list"):
            fp = pdir / fname
            if fp.exists():
                cache[f"https://raw.githubusercontent.com/id002/QuantumultX/main/rules/{fname}"] = fp.read_text(
                    encoding="utf-8-sig"
                )
    compiled, bundle_policy, conflict_log, source_stats = compile_bundles(cfg, cache)

    print("[2/5] Running golden sequential-match assertions ...")
    golden_failures = run_golden_tests(cfg, golden, compiled, bundle_policy)
    golden_total = len(golden.get("domain_tests", [])) + len(golden.get("ip_tests", []))
    if golden_failures:
        print(f"GOLDEN TEST FAILED ({len(golden_failures)}/{golden_total}):", file=sys.stderr)
        for f in golden_failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"      PASS: all {golden_total} golden test cases verified.")

    print("[3/5] Running purity and volume circuit breakers ...")
    breaker_errors = check_circuit_breakers(cfg, compiled, prev_manifest, args.force)
    if breaker_errors:
        print("CIRCUIT BREAKER TRIGGERED:", file=sys.stderr)
        for e in breaker_errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("      PASS: purity, min_rules, and delta ratio checks passed.")

    print("[4/5] Checking upstream repository health ...")
    health = [] if args.skip_health else check_upstream_health(cfg)

    print("[5/5] Writing native Quantumult X rule bundles ...")
    manifest = write_outputs(
        cfg=cfg,
        compiled=compiled,
        bundle_policy=bundle_policy,
        conflict_log=conflict_log,
        source_stats=source_stats,
        health=health,
        prev_dir=prev_dir,
        out_dir=Path(args.out_dir),
        now_ts=now_ts,
    )

    md_path = Path(args.summary_md) if args.summary_md else None
    md = write_markdown_summary(manifest, golden_total, md_path)
    print("\n" + md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
