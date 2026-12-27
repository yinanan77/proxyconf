# proxyconf

Validate Loon / Surge / Clash proxy configs, and trace **why a domain
routes where it does**.

Sub-Store and subconverter already convert subscriptions. What they do
not do is tell you why `gemini.google.com` suddenly goes DIRECT, or why
your policy groups are empty. proxyconf is a config doctor.

**Try it in the browser** (nothing is uploaded, checks run locally):
<https://yinanan77.github.io/proxyconf/>

## Install

proxyconf is not on PyPI yet; install from GitHub:

```sh
pip install git+https://github.com/yinanan77/proxyconf.git
```

Or clone the repo and run `python -m proxyconf.cli ...` from its root.
Requires Python 3.10+.

## Commands

| Command | What it does |
|---|---|
| `check` | Validate a config: curly quotes, punycode en-dashes (`xn–` instead of `xn--`), duplicate and shadowed rules, rules pointing at groups that do not exist, missing `FINAL`/`MATCH`, invalid CIDR / port / regex values, placeholder URLs, DNS and MitM footguns. Exits 1 if any error is found, so it can gate CI. |
| `trace` | Simulate first-match routing for a domain and print every rule checked until the match, plus the policy-group chain. `--fetch-remote` also downloads `DOMAIN-SET` / `RULE-SET` / `[Remote Rule]` lists and matches against them. |
| `fix` | Auto-fix the safe mechanical mistakes (curly quotes, `xn–`). The fixed config goes to stdout, a summary of changes to stderr. |
| `convert` | Convert the rule list between Loon/Surge syntax and Clash/Mihomo syntax (`FINAL` <-> `MATCH`). Rules only; nodes and groups are left to you. |
| `explain` | Explain one rule in plain Chinese. |
| `stats` | Config statistics as JSON: format, group/rule counts, rule types, remote sources. |
| `diff` | Diff the groups and rules of two configs as JSON. |
| `nodes` | Test a node-name filter regex against sample node names, before you paste it into a Remote Filter. |

## Usage

```sh
proxyconf check my-loon.conf
proxyconf trace my-loon.conf gemini.google.com
proxyconf trace my-loon.conf gemini.google.com --fetch-remote
proxyconf fix my-loon.conf > my-loon.fixed.conf
proxyconf convert my-loon.conf --to clash
proxyconf explain "DOMAIN-SUFFIX,google.com,Proxy"
proxyconf stats my-loon.conf
proxyconf diff old.conf new.conf
proxyconf nodes "US|HK" "US-01" "JP-01"
```

Try it on the bundled sample (it deliberately contains a shadowed rule):

```sh
proxyconf check examples/loon-sample.conf
proxyconf trace examples/loon-sample.conf gemini.google.com
```

## Roadmap

- [x] Remote rule list fetching for trace (`trace --fetch-remote`, DOMAIN-SET / RULE-SET)
- [x] Policy group chain resolution (group -> group -> node)
- [x] Shadowed-rule and filter-regex detection
- [x] Web UI: paste a config, get a report (<https://yinanan77.github.io/proxyconf/>)
- [ ] Publish to PyPI
- [ ] More real-world config fixtures in tests (anonymized)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). If proxyconf misdiagnoses your
config, open an issue with a minimal anonymized snippet — remove
subscription URLs and tokens first.

## License

MIT

---

# 中文说明

校验 Loon / Surge / Clash 配置，并追踪**某个域名为什么走了直连或某个策略组**。
转换订阅已经有 Sub-Store 和 subconverter 了，这个工具做的是配置体检：
弯引号、punycode 里的 en-dash、重复/被遮蔽的规则、指向不存在策略组的规则、
缺失的 FINAL、非法的 CIDR/端口/正则、没替换的占位符订阅链接。

网页版（本地运行，不上传配置）：<https://yinanan77.github.io/proxyconf/>

安装（尚未发布到 PyPI，从 GitHub 装）：

```sh
pip install git+https://github.com/yinanan77/proxyconf.git
```

常用命令：`check` 体检、`trace 配置 域名` 追踪路由、`fix` 自动修弯引号和
`xn–`、`convert --to clash` 转规则、`explain "规则"` 中文解释一条规则、
`stats` 统计、`diff 旧 新` 对比两份配置、`nodes "正则" 节点名...` 测节点筛选。

感谢 [LINUX DO](https://linux.do) 社区的支持与反馈。
