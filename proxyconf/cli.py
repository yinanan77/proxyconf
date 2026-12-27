"""Command line interface.

proxyconf check|trace|fix|convert|explain|stats|diff|nodes ...
Run `proxyconf --help` or `proxyconf <command> --help` for details.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import (autofix, convert_rules, diff_configs, explain_rule, fetch_rules,
                   match_domain_rule, parse,
                   remote_rule_sources, resolve_chain, stats, test_node_filter, trace_domain, validate)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="proxyconf",
        description="Validate and convert Loon / Surge / Clash proxy configs.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_check = sub.add_parser("check", help="validate a config file")
    p_check.add_argument("file")
    p_conv = sub.add_parser("convert", help="convert the rule list")
    p_conv.add_argument("file")
    p_conv.add_argument("--to", choices=["clash", "loon", "surge"], required=True)
    p_trace = sub.add_parser("trace", help="trace routing for a domain")
    p_trace.add_argument("file")
    p_trace.add_argument("domain")
    p_diff = sub.add_parser("diff", help="diff rules/groups of two configs")
    p_diff.add_argument("file")
    p_diff.add_argument("other")
    p_exp = sub.add_parser("explain", help="explain a rule in plain Chinese")
    p_exp.add_argument("rule")
    p_stats = sub.add_parser("stats", help="config statistics")
    p_stats.add_argument("file")
    p_nodes = sub.add_parser("nodes", help="test a node-name filter regex")
    p_nodes.add_argument("pattern")
    p_nodes.add_argument("names", nargs="+", help="node names to test")
    p_fix = sub.add_parser("fix", help="auto-fix curly quotes and punycode en-dashes")
    p_fix.add_argument("file")
    p_trace.add_argument("--fetch-remote", action="store_true",
                         help="also fetch remote rule lists and match against them")
    args = ap.parse_args(argv)

    text = Path(args.file).read_text(encoding="utf-8", errors="replace") if hasattr(args, "file") else ""
    if args.cmd == "nodes":
        hits = test_node_filter(args.pattern, args.names)
        for n in args.names:
            print(("MATCH " if n in hits else "  -   ") + n)
        print(f"{len(hits)}/{len(args.names)} matched")
        return 0
    if args.cmd == "fix":
        fixed, fixes = autofix(text)
        for f in fixes:
            print(f, file=sys.stderr)
        print(fixed, end="")
        return 0
    if args.cmd == "explain":
        print(explain_rule(args.rule))
        return 0
    cfg = parse(text)
    if cfg.fmt == "unknown":
        print("error: could not detect config format (Loon/Surge/Clash)", file=sys.stderr)
        return 2
    if args.cmd == "diff":
        other = parse(Path(args.other).read_text(encoding="utf-8", errors="replace"))
        import json as _json
        print(_json.dumps(diff_configs(cfg, other), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "stats":
        import json as _json
        print(_json.dumps(stats(cfg, text), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "check":
        issues = validate(cfg)
        for issue in issues:
            print(issue)
        errors = sum(1 for i in issues if i.level == "error")
        print(f"{cfg.fmt}: {len(cfg.groups)} groups, {len(cfg.rules)} rules, "
              f"{errors} errors, {len(issues) - errors} warnings")
        return 1 if errors else 0
    if args.cmd == "trace":
        matched = None
        for lineno, rule, hit in trace_domain(cfg, args.domain):
            print(f"{'MATCH' if hit else '  -  '} line {lineno}: {rule}")
            if hit:
                matched = rule
        if args.fetch_remote:
            for lineno, url, policy in remote_rule_sources(text):
                try:
                    rules = fetch_rules(url)
                except Exception as exc:  # network errors are reported, not fatal
                    print(f"remote line {lineno}: fetch failed ({exc}) {url}")
                    continue
                hits = [r for r in rules if match_domain_rule(r, args.domain)]
                print(f"remote line {lineno}: {len(rules)} rules, policy={policy or '?'}"
                      + (f", MATCH {hits[0]}" if hits else ", no match"))
        if matched:
            parts = [x.strip() for x in matched.split(",")]
            policy = parts[1] if parts[0].upper() in ("FINAL", "MATCH") else parts[-1]
            chain = resolve_chain(cfg, text, policy)
            if len(chain) > 1:
                print("policy chain: " + " -> ".join(chain))
        return 0
    for line in convert_rules(cfg, args.to):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
