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
