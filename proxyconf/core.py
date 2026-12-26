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
