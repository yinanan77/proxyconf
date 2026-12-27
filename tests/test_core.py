from proxyconf.core import convert_rules, parse, validate

LOON = """[Proxy Group]
Proxy = select,DIRECT
US = url-test,Proxy

[Rule]
DOMAIN-SUFFIX,google.com,Proxy
DOMAIN-SUFFIX,google.com,Proxy
DOMAIN,example.org,MissingGroup
FINAL,Proxy
"""

CLASH = """proxy-groups:
  - name: Proxy
    type: select
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - MATCH,Proxy
"""


def test_detect_and_parse_loon():
    cfg = parse(LOON)
    assert cfg.fmt == "surge"  # no Loon-only sections in this fixture
    assert cfg.groups == ["Proxy", "US"]
    assert len(cfg.rules) == 4


def test_validate_finds_duplicate_and_missing_group():
    issues = validate(parse(LOON))
    messages = [i.message for i in issues]
    assert any("duplicate" in m for m in messages)
    assert any("MissingGroup" in m for m in messages)


def test_validate_curly_quotes_and_en_dash():
    text = "[Rule]\nDOMAIN,xn\u2013test.com,DIRECT\n# \u201cbad\u201d\n"
    messages = [i.message for i in validate(parse(text))]
    assert any("en-dash" in m for m in messages)
    assert any("curly quote" in m for m in messages)


def test_clash_parse_and_convert():
    cfg = parse(CLASH)
    assert cfg.fmt == "clash"
    assert cfg.groups == ["Proxy"]
    assert convert_rules(cfg, "loon")[-1] == "FINAL,Proxy"
    assert convert_rules(parse(LOON), "clash")[-1] == "- MATCH,Proxy"


def test_remote_rule_sources_and_match():
    from proxyconf.core import match_domain_rule, remote_rule_sources
    text = "[Remote Rule]\nGoogle = https://example.com/g.list, policy=Proxy\n[Rule]\nRULE-SET,https://example.com/a.list,DIRECT\n"
    src = remote_rule_sources(text)
    assert src[0][2] == "Proxy" and src[1][2] == "DIRECT"
    assert match_domain_rule("DOMAIN-SUFFIX,google.com", "gemini.google.com")
    assert not match_domain_rule("DOMAIN,google.com", "gemini.google.com")


def test_autofix_curly_quotes_and_en_dash():
    from proxyconf.core import autofix
    fixed, fixes = autofix("# \u201cbad\u201d\nDOMAIN,xn\u2013test.com,DIRECT\n")
    assert fixed == '# "bad"\nDOMAIN,xn--test.com,DIRECT\n'
    assert len(fixes) == 3
    # A clean config is untouched and reports no fixes.
    assert autofix(LOON) == (LOON, [])


def test_trace_stops_at_first_match():
    from proxyconf.core import trace_domain
    hits = trace_domain(parse(LOON), "gemini.google.com")
    assert len(hits) == 1 and hits[0][2] is True
    hits = trace_domain(parse(LOON), "example.org")
    assert [hit for _line, _rule, hit in hits] == [False, False, True]
    # FINAL catches anything else.
    hits = trace_domain(parse(LOON), "unrelated.example.net")
    assert hits[-1][1] == "FINAL,Proxy" and hits[-1][2] is True


def test_validate_missing_final_and_shadowed():
    text = """[Proxy Group]
Proxy = select,DIRECT

[Rule]
DOMAIN-KEYWORD,google,Proxy
DOMAIN,gemini.google.com,DIRECT
"""
    messages = [i.message for i in validate(parse(text))]
    assert any("no FINAL/MATCH" in m for m in messages)
    assert any("shadowed by DOMAIN-KEYWORD,google" in m for m in messages)


def test_validate_value_checks():
    text = """[Proxy Group]
Proxy = select,DIRECT

[Rule]
IP-CIDR,999.0.0.0/33,Proxy
DST-PORT,70000,Proxy
DOMAIN-REGEX,[,Proxy
FINAL,Proxy
"""
    messages = [i.message for i in validate(parse(text))]
    assert any("invalid CIDR" in m for m in messages)
    assert any("invalid port" in m for m in messages)
    assert any("invalid regex" in m for m in messages)


def test_validate_dns_and_filter_regex():
    text = """[General]
doh-server = http://dns.example.com/dns-query

[Remote Filter]
Nodes = name-regex, FilterKey = "(["
[Proxy Group]
Proxy = select,DIRECT

[Rule]
FINAL,Proxy
"""
    messages = [i.message for i in validate(parse(text))]
    assert any("DoH server must be https" in m for m in messages)
    assert any("invalid filter regex" in m for m in messages)


def test_stats_diff_explain_nodes():
    from proxyconf.core import diff_configs, explain_rule, stats, test_node_filter
    cfg = parse(LOON)
    summary = stats(cfg, LOON)
    assert summary["groups"] == 2 and summary["rules"] == 4
    assert summary["rule_types"]["DOMAIN-SUFFIX"] == 2
    diff = diff_configs(cfg, parse(CLASH))
    assert diff["groups_removed"] == ["US"] and diff["groups_added"] == []
    assert "MATCH,Proxy" in diff["rules_added"]
    assert "兜底" in explain_rule("FINAL,Proxy")
    assert "未知规则类型" in explain_rule("FOO,bar,Proxy")
    assert test_node_filter("US|HK", ["US-01", "JP-01", "HK-02"]) == ["US-01", "HK-02"]


def test_resolve_chain():
    from proxyconf.core import resolve_chain
    text = "[Proxy Group]\nProxy = select,US,DIRECT\nUS = url-test,Proxy\n\n[Rule]\nFINAL,Proxy\n"
    assert resolve_chain(parse(text), text, "Proxy") == ["Proxy", "US"]
    assert resolve_chain(parse(text), text, "DIRECT") == ["DIRECT"]


def test_cli_check_trace_explain_fix(tmp_path=None, capsys=None):
    # Written without pytest fixtures so the suite also runs under a
    # plain test runner; pytest passes tmp_path/capsys, which we ignore.
    import contextlib
    import io
    import tempfile
    from pathlib import Path

    from proxyconf.cli import main

    with tempfile.TemporaryDirectory() as tmp:
        conf = Path(tmp) / "my.conf"
        conf.write_text(LOON, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            # LOON points a rule at MissingGroup, so check must fail.
            assert main(["check", str(conf)]) == 1
            assert main(["trace", str(conf), "gemini.google.com"]) == 0
            assert main(["explain", "FINAL,Proxy"]) == 0
            assert main(["nodes", "US|HK", "US-01", "JP-01"]) == 0
        printed = out.getvalue()
        assert "MissingGroup" in printed
        assert "MATCH" in printed and "1/2 matched" in printed

        bad = Path(tmp) / "bad.conf"
        bad.write_text("[Rule]\nDOMAIN,xn\u2013test.com,DIRECT\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            assert main(["fix", str(bad)]) == 0
        assert "xn--test.com" in out.getvalue()
        assert "en-dash" in err.getvalue()
