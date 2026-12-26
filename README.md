# proxyconf

Validate Loon / Surge / Clash proxy configs, and trace **why a domain
routes where it does**.

Sub-Store and subconverter already convert subscriptions. What they do
not do is tell you why `gemini.google.com` suddenly goes DIRECT, or why
your policy groups are empty. proxyconf is a config doctor:

- **check** — catches the mistakes that silently break configs:
  curly quotes (`“…”`) in filters, en-dashes in punycode (`xn–` instead
  of `xn--`), duplicate rules, rules pointing at policy groups that do
  not exist, and placeholder subscription URLs left in the file.
- **trace** — simulate first-match rule routing for a domain and print
  every rule checked until the match, so you can see exactly which rule
  sent it to DIRECT or to a group.
- **convert** — convert the rule list between Loon/Surge syntax and
  Clash/Mihomo syntax (`FINAL` <-> `MATCH`).

## Install

```sh
pip install proxyconf
```

## Usage

```sh
proxyconf check my-loon.conf
proxyconf convert my-loon.conf --to clash
```

## Roadmap

- [x] Remote rule list fetching for trace (`trace --fetch-remote`, DOMAIN-SET / RULE-SET)
- [x] Policy group chain resolution (group -> group -> node)
- [x] Shadowed-rule and filter-regex detection
- [ ] Web UI: paste a config, get a report

## License

MIT

---

# 中文说明

校验 Loon / Surge / Clash 配置，并追踪**某个域名为什么走了直连或某个策略组**。
转换订阅已经有 Sub-Store 和 subconverter 了，这个工具做的是配置体检：
弯引号、punycode 里的 en-dash、重复规则、指向不存在策略组的规则、没替换的占位符订阅链接。
