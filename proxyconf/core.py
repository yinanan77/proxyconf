"""Core parsing, validation and rule conversion.

Supported inputs (rule sections):
- Loon / Surge INI-style configs with [Proxy Group], [Rule], [Remote Rule]
- Clash / Mihomo YAML configs with proxy-groups: and rules:

Validation catches the mistakes that silently break real configs:
curly quotes, en-dashes in punycode, duplicate rules, rules pointing at
policy groups that do not exist, and placeholder subscription URLs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CURLY = {"\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'"}
EN_DASH = "\u2013"
BUILTIN_POLICIES = {"DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "PASS"}
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "GEOSITE", "FINAL",
    "MATCH", "USER-AGENT", "URL-REGEX", "PROCESS-NAME", "SRC-IP-CIDR",
    "DST-PORT", "SRC-PORT", "PROTOCOL", "AND", "OR", "NOT",
}


@dataclass
class Issue:
    line: int
    level: str  # error | warning
    message: str

    def __str__(self) -> str:
        return f"line {self.line}: [{self.level}] {self.message}"


@dataclass
class Config:
    fmt: str  # loon | surge | clash
    groups: list[str] = field(default_factory=list)
    rules: list[tuple[int, str]] = field(default_factory=list)  # (line, text)
    lines: list[str] = field(default_factory=list)


def detect_format(text: str) -> str:
    if re.search(r"(?m)^proxy-groups\s*:", text) or re.search(r"(?m)^rules\s*:", text):
        return "clash"
    if "[Proxy Group]" in text or "[Rule]" in text:
        # Loon uses [Remote Proxy]/[Remote Filter]; Surge uses policy-path.
        if "[Remote Proxy]" in text or "[Remote Filter]" in text:
            return "loon"
        return "surge"
    return "unknown"


def parse(text: str) -> Config:
    fmt = detect_format(text)
    cfg = Config(fmt=fmt, lines=text.splitlines())
    section = None
    in_groups = in_rules = False
    for i, raw in enumerate(cfg.lines, 1):
        line = raw.strip()
        if fmt in ("loon", "surge"):
            m = re.match(r"^\[(.+)\]$", line)
            if m:
                section = m.group(1).strip()
                continue
            if not line or line.startswith(("#", ";", "//")):
                continue
            if section == "Proxy Group" and "=" in line:
                cfg.groups.append(line.split("=", 1)[0].strip())
            elif section in ("Rule", "Remote Rule"):
                cfg.rules.append((i, line))
        elif fmt == "clash":
            if re.match(r"^proxy-groups\s*:", line):
                in_groups, in_rules = True, False
                continue
            if re.match(r"^rules\s*:", line):
                in_rules, in_groups = True, False
                continue
            if re.match(r"^[A-Za-z_-]+\s*:", line):
                in_groups = in_rules = False
            if in_groups:
                m = re.search(r"name:\s*['\"]?([^'\"]+?)['\"]?\s*$", line)
                if m:
                    cfg.groups.append(m.group(1).strip())
            if in_rules and line.startswith("- "):
                cfg.rules.append((i, line[2:].strip().strip("'\"")))
    return cfg


def validate(cfg: Config) -> list[Issue]:
    issues: list[Issue] = []
    known = set(cfg.groups) | BUILTIN_POLICIES
    seen: dict[str, int] = {}
    for i, raw in enumerate(cfg.lines, 1):
        for ch, fix in CURLY.items():
            if ch in raw:
                issues.append(Issue(i, "error",
                    f"curly quote {ch!r} breaks parsing; use straight {fix!r}"))
        if "xn" + EN_DASH in raw:
            issues.append(Issue(i, "error",
                "en-dash after 'xn'; punycode needs two ASCII hyphens: xn--"))
        if re.search(r"https?://(example\.com|your[-_]|placeholder|xxx)", raw, re.I):
            issues.append(Issue(i, "warning", "placeholder URL left in config"))
    for lineno, rule in cfg.rules:
        parts = [p.strip() for p in rule.split(",")]
        if not parts or not parts[0]:
            continue
        rtype = parts[0].upper()
        if rtype not in RULE_TYPES:
            issues.append(Issue(lineno, "warning", f"unknown rule type {parts[0]!r}"))
        key = rule.lower()
        if key in seen:
            issues.append(Issue(lineno, "warning",
                f"duplicate rule (first seen on line {seen[key]})"))
        else:
            seen[key] = lineno
        # Policy is the last field, except FINAL/MATCH where it is second.
        policy = None
        if rtype in ("FINAL", "MATCH") and len(parts) >= 2:
            policy = parts[1]
        elif len(parts) >= 3:
            policy = parts[-1]
            if policy.lower() in ("no-resolve",):
                policy = parts[-2]
        if policy and cfg.groups and policy not in known:
            issues.append(Issue(lineno, "error",
                f"rule points at policy {policy!r} which is not a defined group"))
    issues.extend(shadowed_rules(cfg))
    issues.extend(check_filters("\n".join(cfg.lines)))
    issues.extend(extra_checks(cfg, "\n".join(cfg.lines)))
    issues.extend(dns_checks("\n".join(cfg.lines)))
    issues.extend(subscription_hints("\n".join(cfg.lines)))
    issues.extend(value_checks(cfg))
    return sorted(issues, key=lambda x: (x.line, x.level))


def convert_rules(cfg: Config, target: str) -> list[str]:
    """Convert the rule list between loon/surge syntax and clash syntax.

    Only the rule syntax is converted; proxy nodes and groups are left to
    the user because subscription formats differ per provider.
    """
    out = []
    for _lineno, rule in cfg.rules:
        parts = [p.strip() for p in rule.split(",")]
        if not parts:
            continue
        if target == "clash":
            if parts[0].upper() == "FINAL":
                parts[0] = "MATCH"
            out.append("- " + ",".join(parts))
        else:  # loon / surge
            if parts[0].upper() == "MATCH":
                parts[0] = "FINAL"
            out.append(",".join(parts))
    return out


def trace_domain(cfg: Config, domain: str) -> list[tuple[int, str, bool]]:
    """Simulate first-match rule routing for a domain.

    Returns (line, rule, matched) for every rule checked up to and
    including the first match. This answers the question every Loon /
    Surge user asks: why did this domain go DIRECT / through that group?
    """
    domain = domain.lower().strip().rstrip(".")
    out = []
    for lineno, rule in cfg.rules:
        parts = [p.strip() for p in rule.split(",")]
        if not parts:
            continue
        rtype = parts[0].upper()
        matched = False
        if rtype == "DOMAIN" and len(parts) >= 2:
            matched = domain == parts[1].lower()
        elif rtype == "DOMAIN-SUFFIX" and len(parts) >= 2:
            suffix = parts[1].lower().lstrip(".")
            matched = domain == suffix or domain.endswith("." + suffix)
        elif rtype == "DOMAIN-KEYWORD" and len(parts) >= 2:
            matched = parts[1].lower() in domain
        elif rtype in ("FINAL", "MATCH"):
            matched = True
        out.append((lineno, rule, matched))
        if matched:
            break
    return out


def shadowed_rules(cfg: Config) -> list[Issue]:
    """Rules that can never match because an earlier broader rule wins."""
    issues: list[Issue] = []
    keywords: list[tuple[int, str]] = []
    suffixes: list[tuple[int, str]] = []
    for lineno, rule in cfg.rules:
        parts = [p.strip() for p in rule.split(",")]
        if len(parts) < 2:
            continue
        rtype, value = parts[0].upper(), parts[1].lower()
        for kline, kw in keywords:
            if kw and kw in value:
                issues.append(Issue(lineno, "warning",
                    f"shadowed by DOMAIN-KEYWORD,{kw} on line {kline}; this rule never matches"))
                break
        if rtype == "DOMAIN-SUFFIX":
            for sline, suf in suffixes:
                if value == suf or value.endswith("." + suf):
                    issues.append(Issue(lineno, "warning",
                        f"shadowed by DOMAIN-SUFFIX,{suf} on line {sline}"))
                    break
            suffixes.append((lineno, value.lstrip(".")))
        if rtype == "DOMAIN-KEYWORD":
            keywords.append((lineno, value))
    return issues


def check_filters(text: str) -> list[Issue]:
    """Validate regexes in Loon [Remote Filter] / Surge filter lines."""
    issues: list[Issue] = []
    section = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip()
            continue
        if section in ("Remote Filter", "Filter") and "FilterKey" in line:
            for pat in re.findall(r'"([^"]*)"', line):
                try:
                    re.compile(pat)
                except re.error as exc:
                    issues.append(Issue(i, "error", f"invalid filter regex {pat!r}: {exc}"))
    return issues


def resolve_chain(cfg: Config, text: str, policy: str) -> list[str]:
    """Follow policy group references: group -> subgroup -> ..."""
    refs: dict[str, list[str]] = {}
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip()
            continue
        if section == "Proxy Group" and "=" in line:
            name, rest = line.split("=", 1)
            refs[name.strip()] = [p.strip() for p in rest.split(",")[1:]]
    chain, seen, cur = [policy], {policy}, policy
    while cur in refs:
        nxt = next((p for p in refs[cur] if p in refs and p not in seen), None)
        if not nxt:
            break
        chain.append(nxt)
        seen.add(nxt)
        cur = nxt
    return chain


def remote_rule_sources(text: str) -> list[tuple[int, str, str]]:
    """(line, url, policy) for [Remote Rule] entries and RULE-SET rules."""
    out = []
    section = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip()
            continue
        if section == "Remote Rule" and "=" in line:
            _name, rest = line.split("=", 1)
            url = rest.split(",")[0].strip()
            pm = re.search(r"policy\s*=\s*([^,]+)", rest)
            if url.startswith(("http://", "https://", "file://")):
                out.append((i, url, pm.group(1).strip() if pm else ""))
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[0].upper() in ("RULE-SET", "DOMAIN-SET"):
            out.append((i, parts[1], parts[2]))
    return out


def fetch_rules(url: str, timeout: float = 10.0) -> list[str]:
    """Fetch a remote rule list (http/https or file:// for local lists)."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "proxyconf"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read().decode("utf-8", "replace")
    rules = []
    for raw in body.splitlines():
        line = raw.strip()
        if line and not line.startswith(("#", ";", "//")):
            rules.append(line)
    return rules


def match_domain_rule(rule: str, domain: str) -> bool:
    parts = [p.strip() for p in rule.split(",")]
    if len(parts) < 2:
        return False
    rtype, value = parts[0].upper(), parts[1].lower()
    domain = domain.lower().rstrip(".")
    if rtype == "DOMAIN":
        return domain == value
    if rtype == "DOMAIN-SUFFIX":
        suffix = value.lstrip(".")
        return domain == suffix or domain.endswith("." + suffix)
    if rtype == "DOMAIN-KEYWORD":
        return value in domain
    return False


def autofix(text: str) -> tuple[str, list[str]]:
    """Fix the safe, mechanical mistakes: curly quotes and xn en-dash."""
    fixes: list[str] = []
    out = text
    for ch, fix in CURLY.items():
        if ch in out:
            fixes.append(f"replaced curly quote {ch!r} with {fix!r} ({out.count(ch)}x)")
            out = out.replace(ch, fix)
    bad = "xn" + EN_DASH
    if bad in out:
        fixes.append(f"fixed punycode en-dash ({out.count(bad)}x)")
        out = out.replace(bad, "xn--")
    return out, fixes


def extra_checks(cfg: Config, text: str) -> list[Issue]:
    """Associated checks: missing FINAL, duplicate groups, empty groups,
    GEOIP-before-domain ordering, MITM hostname without script rules."""
    issues: list[Issue] = []
    types = [r.split(",")[0].strip().upper() for _n, r in cfg.rules]
    if cfg.rules and "FINAL" not in types and "MATCH" not in types:
        issues.append(Issue(cfg.rules[-1][0], "warning",
            "no FINAL/MATCH rule; unmatched traffic falls to the app default"))
    seen_groups: dict[str, int] = {}
    section = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            section = m.group(1).strip()
            continue
        if section == "Proxy Group" and "=" in line:
            name = line.split("=", 1)[0].strip()
            if name in seen_groups:
                issues.append(Issue(i, "error", f"duplicate policy group {name!r}"))
            seen_groups[name] = i
            rest = line.split("=", 1)[1]
            if "url-test" in rest or "fallback" in rest:
                if "interval" not in rest:
                    issues.append(Issue(i, "warning",
                        f"group {name!r} is url-test/fallback without interval; "
                        "nodes may not refresh"))
    geoip_at = next((n for n, r in cfg.rules
                     if r.split(",")[0].strip().upper() == "GEOIP"), None)
    if geoip_at:
        later = [n for n, r in cfg.rules if n > geoip_at
                 and r.split(",")[0].strip().upper().startswith("DOMAIN")]
        if later:
            issues.append(Issue(geoip_at, "warning",
                f"GEOIP rule before {len(later)} DOMAIN rules; domain rules "
                "after GEOIP may never match resolved IPs"))
    if "[MitM]" in text and "hostname" in text.lower() and "[Script]" not in text:
        issues.append(Issue(1, "warning",
            "MitM hostname set but no [Script] section; decryption without "
            "scripts usually does nothing"))
    return issues


def test_node_filter(pattern: str, node_names: list[str]) -> list[str]:
    """Which node names a Remote Filter regex actually matches."""
    rx = re.compile(pattern)
    return [n for n in node_names if rx.search(n)]


def dns_checks(text: str) -> list[Issue]:
    issues: list[Issue] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        low = line.lower()
        if low.startswith("dns-server") and "system" in low and "https://" not in low:
            issues.append(Issue(i, "warning",
                "dns-server uses system DNS only; queries may leak to local ISP"))
        if "doh-server" in low or "dns-over-https" in low:
            if "http://" in low:
                issues.append(Issue(i, "error", "DoH server must be https://, not http://"))
        if low.startswith("skip-proxy") and "localhost" not in low and "127.0.0.1" not in low:
            issues.append(Issue(i, "warning",
                "skip-proxy without localhost/127.0.0.1; local services may loop through proxy"))
    return issues


def subscription_hints(text: str) -> list[Issue]:
    """Guess subscription format from URL parameters."""
    issues: list[Issue] = []
    for i, raw in enumerate(text.splitlines(), 1):
        for url in re.findall(r"https?://[^\s,]+", raw):
            if "token=" in url and "flag=" not in url and "target=" not in url:
                issues.append(Issue(i, "warning",
                    "subscription URL has token but no flag/target; "
                    "add &flag=surge (Surge) or use the panel's app-specific link "
                    "if nodes come up empty"))
            if url.startswith("http://"):
                issues.append(Issue(i, "warning",
                    "subscription URL is plain http; nodes and token travel unencrypted"))
    return issues


def stats(cfg: Config, text: str) -> dict:
    from collections import Counter
    types = Counter(r.split(",")[0].strip().upper() for _n, r in cfg.rules)
    return {
        "format": cfg.fmt,
        "groups": len(cfg.groups),
        "rules": len(cfg.rules),
        "rule_types": dict(types.most_common()),
        "remote_sources": len(remote_rule_sources(text)),
        "lines": len(cfg.lines),
    }


def value_checks(cfg: Config) -> list[Issue]:
    """Validate rule values: CIDR syntax, port ranges, regex compilation."""
    import ipaddress
    issues: list[Issue] = []
    for lineno, rule in cfg.rules:
        parts = [p.strip() for p in rule.split(",")]
        if len(parts) < 2:
            continue
        rtype, value = parts[0].upper(), parts[1]
        if rtype in ("IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"):
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                issues.append(Issue(lineno, "error", f"invalid CIDR {value!r}"))
        if rtype in ("DST-PORT", "SRC-PORT"):
            ok = all(p.isdigit() and 1 <= int(p) <= 65535
                     for p in value.replace("-", " ").split())
            if not ok:
                issues.append(Issue(lineno, "error", f"invalid port {value!r}"))
        if rtype in ("DOMAIN-REGEX", "URL-REGEX"):
            try:
                re.compile(value)
            except re.error as exc:
                issues.append(Issue(lineno, "error", f"invalid regex {value!r}: {exc}"))
    return issues


EXPLAIN = {
    "DOMAIN": "域名完全相等时命中",
    "DOMAIN-SUFFIX": "域名等于该后缀或以 .该后缀 结尾时命中",
    "DOMAIN-KEYWORD": "域名包含该关键词时命中（最容易误伤）",
    "IP-CIDR": "目标 IP 在该网段内命中（需要先解析 DNS）",
    "GEOIP": "目标 IP 属于该国家/地区时命中",
    "FINAL": "前面都没命中时的兜底",
    "MATCH": "前面都没命中时的兜底（Clash 写法）",
    "RULE-SET": "远程规则集里任意一条命中",
    "DOMAIN-SET": "远程域名集里任意一条命中",
}


def explain_rule(rule: str) -> str:
    parts = [p.strip() for p in rule.split(",")]
    rtype = parts[0].upper() if parts else ""
    desc = EXPLAIN.get(rtype, "未知规则类型")
    policy = parts[-1] if len(parts) >= 2 else "?"
    return f"{rule}\n  -> {desc}，走策略 {policy}"


def diff_configs(a: Config, b: Config) -> dict:
    ra = {r for _n, r in a.rules}
    rb = {r for _n, r in b.rules}
    return {
        "groups_added": sorted(set(b.groups) - set(a.groups)),
        "groups_removed": sorted(set(a.groups) - set(b.groups)),
        "rules_added": sorted(rb - ra),
        "rules_removed": sorted(ra - rb),
    }
