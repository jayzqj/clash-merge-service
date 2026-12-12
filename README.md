# clash-merge-service

支持 Linux 服务端与 Windows 11 本机版，共用核心逻辑，分别保存配置和检测结果。
Windows EXE 使用、开机启动及打包见 [WINDOWS.md](WINDOWS.md)；Linux 部署继续使用 [deploy/DEPLOY.md](deploy/DEPLOY.md)。

把多个 Clash 订阅合并成一份订阅：逐节点测纯净度和两个站点的 Cloudflare 风险分，可选按纯净度阈值过滤，
套用自定义规则 ini 生成最终 YAML，托管在 VPS 上，以固定地址
`https://xiuyuan.9527653.xyz/subscription/<token>/jay_filtered.yaml` 供 Clash Verge 直接订阅。
token 由服务首次启动时生成（`subscription.token`，与 `config.json` 同目录），完整地址显示在管理页顶部。
旧的公开地址 `/jay_filtered.yaml` 已停用。
同时提供 v2rayN 订阅：`https://xiuyuan.9527653.xyz/subscription/<token>/jay_filtered.txt`，
管理页分别显示两种地址并支持复制，成功通知也同时附上两种地址。
v2rayN 内容在请求时从已发布的 YAML 本地转换为 Base64 分享链接列表，完整检测或重新应用规则后同步更新，
无需额外转换服务。支持 SS（无插件）、SOCKS5（无 TLS）、VMess、VLESS、Trojan、Hysteria2、TUIC、AnyTLS；
VMess/VLESS/Trojan 支持 TCP、WebSocket、gRPC。无法表示的协议、参数及带 `dialer-proxy` 的链式节点会跳过，
不携带 Clash 分组和分流规则，因此两种订阅的节点数可能不同。
响应头 `X-Subscription-Nodes` 和 `X-Subscription-Skipped` 分别给出导出、跳过数量；
有节点但全部不兼容时返回 422，尚未生成订阅时返回 404。访问令牌和禁止缓存策略与 Clash 地址一致。
常驻后端服务（以非 root 用户 `clash-merge` 运行）+ 配置页 `https://xiuyuan.9527653.xyz/admin`。

需求依据：`~/workspace/your_files/clash-merge-subscription-requirements/clash-merge-subscription-requirements.md`
（本文档不重复全部需求，只写实现层面的约定；冲突时以需求文档为准。）

## 语言选择：Python 3.11 + FastAPI + Uvicorn + PyYAML + httpx + cryptography + curl_cffi

- VPS 已有 Python 3.11.2，无需另装运行时；部署就是 `venv + pip install -r requirements.txt`。
- 现有每 3 小时纯净度任务的脚本就是 Python，逐节点自查的方法（mihomo
  切换节点 → 经 mixed port 查 `my.123169.xyz/v1/info` → 记录出口 IP / 国家 /
  fraudScore）沿用原接口；连通性与评分已经拆分，见 `app/purity.py`。
- 服务本身常驻只占几十 MB，适合 2 GB VPS；mihomo 只在每轮检测时临时启动，
  检测完立即停掉，不常驻。
- FastAPI 自带 `/admin` 静态页 + `/api/*`，HTTP Basic 鉴权实现简单；
  PyYAML / httpx 覆盖解析与拉取，cryptography 用于 IPPure 加密网关，curl_cffi 用于模拟 Chrome TLS 指纹进行 CF 检测。

## 结构

```
main.py                  入口 (uvicorn, 127.0.0.1:18080)
app/
  config.py              持久化 config.json、校验、脱敏视图
  fetcher.py             拉取订阅并校验“确实是可解析的 Clash YAML 且 >0 节点”
  merge.py               合并 + 去重（server+port+密码/UUID/路径）+ 按纯净度排序
  purity.py              mihomo 逐节点纯净度检测（复用旧任务方法）
  ippure.py              经节点出口查询并校验 IPPure Cloudflare 风险指数
  ig.py                  校验 IG Systems 出口并将 Bot Score 换算为风险分
  purity_history.py      保存上次成功分数、失败时沿用、按当前或历史分数过滤
  converter.py           本地套用 ini（分组/规则/base 模板/exclude_remarks）
  dialer.py              转换后注入 dialer-proxy、填充后置分组
  notify.py              企业微信通知（成功和失败都发，附过滤值、分钟用时及下次计划）
  pipeline.py            流水线 + 调度器 + 运行锁 + 状态
  web.py                 FastAPI：/health、/admin、/api/*
  static/admin.html      单页管理界面
config.example.json      配置模板（占位符，可提交）
config.json              真实配置（gitignored，含订阅 token 与 webhook，勿提交）
deploy/
  clash-merge.service    systemd 单元（clash-merge 用户、只允许写 /var/lib/clash-merge）
  nginx-xiuyuan.conf     /admin、/api/、/subscription/ 反代；旧 /jay_filtered.yaml 返回 404
  DEPLOY.md              部署步骤（首次部署、git 拉取更新、直接上传文件）
  update.sh              VPS 上的更新脚本：拉取 origin/main，按需重启并检查
  migrate-to-nonroot.sh  一次性迁移：root 部署 → clash-merge 用户 + 带 token 的地址
```

## 配置

`config.json`（首次部署时从 `config.example.json` 复制后填真实值）：

| 字段 | 说明 |
| --- | --- |
| `subscriptions[]` | `{id, url, enabled, name?}`；`url` 可填写订阅地址、分享链接或 Clash YAML/JSON 节点配置，导入后本地节点保存为仅含 `proxies` 的 JSON；名称可选（最多 100 字符）；列表支持编辑或清空名称，仅修改名称不触发执行或改变计划时间；旧配置无名称时显示“未命名”；地址绝不写死在代码里 |
| `interval_seconds` | 默认 3600；最小值 `min_interval_seconds`（默认 300，一轮纯净度检测要几十分钟），最大 86400（一天） |
| `execution_start` / `execution_end` | 每天允许启动完整检测的时段，按北京时间，默认 `08:00`–`23:59`；后台可填写如 `07:00`–`23:00`。格式为 `HH:MM`，包含结束分钟；开始晚于结束表示跨天，两者不能相同，全天执行使用 `00:00`–`23:59`。自动调度、保存配置触发、手动立即执行都遵守此限制；已启动的一轮允许完成 |
| `notify_enabled` | 企业微信总开关；开 = 成功和失败都发，关 = 一条不发；只节点变化不发 |
| `wechat_webhook` | 沿用之前任务的企业微信 webhook（只放配置文件里） |
| `ini_url` | 自定义规则 ini（subconverter 远程配置） |
| `subconverter_base` / `use_remote_subconverter` / `merged_public_url` | 见下“转换方式” |
| `output_path` | 最终文件路径。只能是 `<config.json 所在目录>/output/` 下的 `.yaml` 文件（VPS 上为 `/var/lib/clash-merge/output/jay_filtered.yaml`，不填即此默认值）；桌面版为数据目录下的文件。管理页只读，接口拒绝修改，只能改 `config.json`。不合法时该轮在写文件步骤失败 |
| `purity_enabled` | 只控制纯净度评分请求；关闭仍必须检测连通性，有历史分数时继续沿用。评分失败不累计连通性失败 |
| `cloudflare_enabled` | CF 检测总开关，默认开启。通过节点出口获取 IPPure 检测数据，再向网关提交数据并读取风险指数。两次请求都使用 Windows 桌面版 Chrome 158 的简体中文请求头。检测请求使用 `curl_cffi` 的 `chrome` TLS 预设。请求头版本固定，不随本机浏览器升级。检测关闭、接口失败或出口 IP 不匹配时，只复用相同检测版本的 IPPure 风险分。更换检测版本会保留纯净度历史。 |
| `cloudflare_ig_enabled` | 默认开启，受 CF 总开关控制。通过当前节点在同一条连接上核对出口 IP 并读取 IG Systems 演示站的 Bot Score。同一轮的所有检测线程合计每秒最多开始一次 IG 节点检查。遇到 401、403 或 429，本轮暂停 IG 检测。只显示本轮有效结果。 |
| `purity_filter_enabled` | 默认关；开启后先要求本轮连通，再用本轮或历史分数比较阈值。没有任何分数的不返回。跳过连通性测试的节点不受此过滤限制。必须同时启用评分 |
| `purity_threshold` | 后台「纯净度 预留%」，默认 15；输入 0–100 的数字（支持小数），15 表示保留 ≤15%，包含 15%。保存后下轮完整检测生效；过滤关闭时保留阈值但不使用 |
| `purity_workers` | 并行检测 worker 数（1–8，默认 1 = 串行）；每个 worker 独占一个 mihomo 实例（端口 base+i、工作目录 `mihomo/worker-i`），节点轮询分片。4 worker 时 409 节点一轮约 10–20 分钟（串行约 60 分钟）。2GB VPS 建议 ≤4，每个实例多占约 30–50MB。管理页可调 |
| `purity_delay_screen` | 默认开：批量检测连通性；关闭改为逐个检测，失败节点当轮立即排除 |
| `connectivity_url` / `connectivity_timeout_ms` | 独立于评分接口的 HTTP 连通性目标（默认 Cloudflare generate_204）与超时（默认 10000ms，范围 1000–30000），默认连续 3 次，至少通过 2 次；可选 5 次，至少通过 3 次 |
| `connectivity_skip_keywords` | 后台「跳过连通性测试的节点关键字」，默认 `["racknerd"]`，不区分大小写，最多 50 个、每个不超过 64 字符。匹配的普通节点不做独立连通性采样，直接视为本轮连通，仍检测纯净度，但不按纯净度过滤（分数超标、无分数或评分失败仍输出，且评分失败不计入分片的连续评分失败）。RackNerd 可作为优先前置候选，但必须通过静态节点的完整链路检测才会采用；其他跳过检测的节点不作为前置。静态 TCP 节点的完整链路检测不受关键字豁免。批量模式下内核对整组测延迟时可能顺带探测到豁免节点，但结果不使用。空数组表示全部节点都测连通性 |
| `fetch_proxy_url` / `fetch_direct_fallback` | 下载代理；默认开启代理失败后直连重试。只影响订阅和规则下载，不改变节点检测链路；报告记录每个源的实际下载路径 |
| `min_nodes_per_subscription` | 后台「订阅地址最少节点数」，默认 5；订阅地址拉取到的节点少于该数量时记为失败（跳过并列入 `sources_failed`），0 表示不限制。直接填写的节点分享链接不受影响 |
| `linuxdo_purity_threshold` | 后台「LinuxDo 分组纯净度上限%」，默认 15，0–100（支持小数，包含等于）。填充 ini 中名字含 `LinuxDo` 的 url-test 分组：只放分数不高于该值的非 http 已输出节点，没有分数的不放，无达标节点时为 `REJECT`。不受纯净度过滤开关影响；完整执行和「重新应用规则」都按当前值计算。设计见 `docs/adr/0001`–`0012` |
| `check_front` / `check_front_enabled` | 可选额外前置候选。后置 TCP 节点优先尝试名称含 `racknerd` 的节点（不区分大小写），按实际协议 `tuic > anytls > hysteria2（hy2）> vless > 其他协议` 排序；同一服务器的不同协议也逐个尝试。仅当这些候选对该后置的链路均失败，才回退到本轮已测通的普通节点，最多追加 8 个不同地区或端点的候选。自定义候选也须检测，通过后按同样规则过滤并输出。最终 `dialer-proxy` 固定到实测前置节点名，实际使用的前置带 `【本轮前置】` 标识 |
| `mihomo_bin` / `mihomo_workdir` / `mihomo_mixed_port` / `mihomo_controller_port` | 检测用 mihomo 的位置与端口（默认 7890 / 9090，避开 sing-box 已占端口，部署时先核对） |

管理员账号密码**不在** `config.json` 里，来自环境变量：

```
ADMIN_USER=jayzqj            # 默认即 jayzqj
ADMIN_PASSWORD=<只写在 VPS 的 /etc/clash-merge/env 里>
# 或 ADMIN_PASSWORD_FILE=/etc/clash-merge/admin_password
```

登录后的管理页和 API 完整显示订阅 URL（含 token，只有管理员登录后能看到）。
webhook 只显示是否已设置；`check_front` 只回显名字、类型、服务器和端口，
密码不回显。日志和企业微信通知里不出现订阅 URL。

## 流水线（硬性顺序）

1. 拉取全部已启用的订阅源；响应必须确实是可解析的 Clash YAML 且节点数 > 0，
   不能只看 HTTP 200（已知故障：某订阅曾返回 HTTP 400 纯文本
   `Subscription source #10 could not be fetched…`）。
   单个源失败（HTTP 错误、空订阅、解析失败）只跳过该源，用其余源继续跑，
   失败的源（地址 + 原因）记进本轮报告的 `sources_failed`；只有全部源都
   失败时整轮才失败。成功通知里显示订阅源成功/总数（如 3/4），并提示有源
   失败、地址见管理页（通知里从不出现订阅地址）；管理页有“末轮失败的订阅源”
   一栏，显示失败地址和原因。
2. 合并 + 去重。去重键 = 除名字外的全部连接字段（server、port、密码/UUID、
   `servername`/`sni`、`ws-opts` 的 path/Host 等身份字段的组合；实现见
   `app/merge.py::dedup_key`）。**不能**只按 server+port 去重，也不能只按
   server+port+密码/UUID 去重：实测共用同一 Cloudflare IP 的 vless 节点
   密码/UUID 相同，只靠 `servername` 与 `ws-opts.path` 区分；反过来，
   共用 server+port 的 hysteria2 节点（洛杉矶 1/2 号、东京 1–3 号）除名字
   外全部字段相同，是同一端点挂了多个名字，按规则应合并为一个。
3. 先做独立的连通性检测。普通节点从运行设备直连检测；后置 TCP 节点优先按 `tuic > anytls > hysteria2 > vless > 其他协议` 尝试 RackNerd 前置，逐条验证完整链路，全部失败后才尝试本轮已测通的普通前置。每个后置独立回退，已通过的链路不再切换。默认 HTTP 测试目标为 Cloudflare generate_204，超时 10 秒，默认连续 3 次、至少通过 2 次（可选 5 次、至少通过 3 次）；失败的节点本轮立即排除，不等待连续三轮，也不允许历史分数把它保留下来。没有候选前置的后置节点不返回。
   评分在已连通节点上单独执行，使用同一个前置和链路。前置选择遵守协议和纯净度过滤，优先使用可以发布的候选，避免固定到即将被过滤的前置；默认跳过独立连通性检测的 RackNerd 继续保留纯净度过滤豁免。评分接口故障不会跳过连通性测试；最多两次 × 10 秒评分请求，同一分片连续三个已连通节点评分失败后暂缓该分片后续评分，下轮重试。
   本轮未取得评分时沿用最近成功分数；纯净度过滤关闭则保留已连通的无分数节点，开启则还须本轮或历史分数不高于阈值，没有分数的节点不返回。前置被评分过滤移除时，依赖它的后置也移除。评分不影响连通性判定。
   `purity_history.json` 使用连接参数 SHA256 保存评分；`availability.json` 仅用于显示连通失败记录。内核启动失败或中途退出则整轮失败，不把未测节点作为通过发布。
   以节点名 `84-IG47-35% 🇯🇵 日本 01` 为例，`84` 为 [IPPure](https://ippure.com/cloudflare) 的风险指数 `risk_score`，`IG47` 为 [IG Systems](https://ig.systems/en/cloudflare-demo) 的 Bot Score 换算值（原始分 `53`，风险分 `100 - 53 = 47`）。两项风险分越低越好。`35%` 为纯净度分，三项中只有它参与排序、过滤和纯净度分组。
   IG 的检测连接或出口 IP 不一致、原始分不在 1–99 之间、请求失败或检测关闭时，省略 IG 段，如 `84-35%`。IPPure 无可用分数时，仍可显示 `IG47-35%`。两个站点分别对请求评分，即使出口 IP 相同，分数也可能不同。CleanIP 公开页面展示的是浏览器环境综合分，未找到独立的 Bot Score，因此没有把它计入 CF 分数。
4. 套用 ini（见下）。
5. 转换之后为静态 TCP 后置固定 `dialer-proxy`，目标为本轮实际测通的前置节点名，确保使用时链路与检测时一致。实际被返回的静态节点使用的前置名称加入 `【本轮前置】`，例如 `5% 【本轮前置】 tu5-racknerd-060edc 203.0.113.8`；若本轮使用多个前置则分别标记，未使用的候选不标记，下轮重选时清除旧标识。分组和 `dialer-proxy` 引用同步改名。UDP 后置保持协议支持的直连检测方式；后置分组填入已通过过滤的后置节点。报告 `tested_chains` 逐项记录后置与前置的对应关系。
   ini 中名字包含「本轮前置」的分组（例如 ``custom_proxy_group=⏩ 本轮前置分组`select`(本轮前置)`[]DIRECT``）在最终改名后按实际 `dialer-proxy` 引用填充，前置去重，保留显式配置的 `DIRECT` 等选项。完整检测和重新应用规则均更新成员；没有使用中的前置时仅保留显式选项，未配置选项则使用 `REJECT`。
   检测内核允许 IPv6 入口，避免将使用 IPv6 地址的 RackNerd 等节点误判为不可用。域名入口在未指定 `ip-version` 时继续按 IPv4 解析，保留静态网关的既有检测路径；节点显式配置的地址族策略保持不变。发布的节点含 IPv6 入口时，自动将订阅顶层 `ipv6` 设为 `true`，避免模板再次禁用已验证的入口；模板的 DNS 设置保持不变，重新应用规则也执行同样处理。
   低纯净分组仍使用 ≤15 分且非 http 的已输出节点。
   linux.do 分组的结构、测速地址和分流规则都写在 ini 中，服务只替换名字含 `LinuxDo` 的 url-test 分组成员（阈值见 `linuxdo_purity_threshold`）。ini 写法见 `docs/adr/0011-linuxdo-groups-defined-in-ini.md`。
6. 发布前保护仍拒绝订阅来源异常造成的非预期数量骤减。因本轮连通性失败、评分阈值或前置依赖主动排除的节点计入预期缩减；全部被排除时允许发布空节点列表（空组使用 REJECT），避免继续返回已测失败节点。
7. 成功才原子替换输出文件：临时文件写在 `config.json` 同目录（不在 `output/`
   里，候选文件不会被下载到），`mihomo -t` 校验通过后 `os.replace`；
   失败时临时文件被删除。任何一步失败都保留上一次的好文件，并记录失败步骤 + 原因。
   写入前再次校验 `output_path`，不在输出目录内就拒绝写。

订阅由本服务提供：`GET /subscription/<token>/jay_filtered.yaml`，token 比较用
`compare_digest`，不对一律 404，响应带 `Cache-Control: no-store`。公网域名来自
环境变量 `CLASH_MERGE_PUBLIC_BASE`（只接受 `https://域名`），未设置时管理页和通知显示“未配置”。
企业微信成功通知里写完整地址（含 token）。uvicorn access log 已关闭，避免 token 进 journal。

运行锁：上一轮没跑完时，调度或手动触发直接跳过并记日志，绝不并发跑两轮。
配置页提供「只保存，下轮生效」和「保存设置并立即执行」两种操作。
只保存会持久化配置，不启动检测，不打断正在运行的一轮，并保留已有的下次执行计划；
如果修改后的执行时段不允许原计划时间，则顺延到允许的时间。新间隔用于后续轮次。
接口使用 `PUT /api/config` 的 `run_now: false` 选择只保存，该字段不写入配置文件。
未传 `run_now` 或传 `true` 保持原行为：在允许时段内立即按新配置跑一轮（已有一轮在跑时不另起，接口返回
`run_started: false`，改动从下一轮生效），并按新间隔重算下次执行时间——
调度器会被立即唤醒，按新的下次时间等待。时段外不启动完整检测，下一次执行
顺延到下一个开始时间；服务重启也会修正旧计划，避免在禁止时段补跑。
已在运行的任务允许完成，结束后再根据当前间隔和时段安排下一轮。
「重新应用规则」仅更新现有文件，不运行完整检测，不受此启动时段限制。订阅源并发拉取。

**重新应用规则**：改了 gist 上的 ini 后，不用等下一轮整点执行，管理页
点「重新应用规则」即可：用最新的 ini 对当前订阅文件重新算分组和规则，
不重新测纯净度（几秒完成）。只对文件里已有的节点生效——被预过滤或连续
失败隐藏的节点不会因此回来，节点名也不改，这些都等下一轮完整执行。
结果显示在「上次执行结果」里（`kind: "reapply"`）。管理页还只读显示
ini 的 `exclude_remarks` 内容和上轮实际过滤掉的节点名。

## 转换方式（实现时做的决定）

需求文档写的是调远程 subconverter
`/sub?target=clash&url=<源>&config=<ini>`。但 `url=` 必须是远程服务能拉到的
公开地址，而合并后的中间文件只存在于 VPS 本地——最终公开地址是本流水线的
**输出**，不能同时当输入，直接照抄会形成循环。

因此 v1 默认**本地套用 ini**（`app/converter.py`）：解析 ini 的
`custom_proxy_group`（分组名正则 / 分组引用 / url-test 参数）、`ruleset`
（生成 rule-providers 与 rules）、`clash_rule_base`（拉取 base_jay.yaml 作模板，
ini 没配 base 时用最小内置模板；配了但拉取失败则本轮失败、保留旧文件）、`exclude_remarks`（按 ini 正则过滤节点）。
分组名在 ini 原文件里有跨行断开的情况（如 🚪 ISP 链式前置分组），解析时已做
逻辑行重接；分组名与正则以 ini 现行内容为准。

严格验证模式强制本地转换，旧远程转换字段仅为兼容保留，不会通过外部中间地址重新带入未测节点。

## 通知

开关打开时，成功和失败都发企业微信；失败说明失败步骤和原因；只节点数量 /
内容变化、不伴随成功或失败时不发。通知不附发送方信息。

成功通知的后置节点仅显示数量，不显示 TCP / UDP 注入明细。
成功和失败通知都显示本轮纯净度过滤开关及配置值、执行间隔、每天执行时段、下次执行时间
（北京时间）和本轮用时。执行间隔、用时均以分钟显示，最多保留两位小数。
下次执行时间与后台调度一致；运行中修改间隔时通知显示更新后的间隔和计划，
过滤值则对应本轮实际使用的配置。

## 本地运行（开发机）

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp config.example.json config.json   # 填真实值；config.json 不提交
ADMIN_USER=jayzqj ADMIN_PASSWORD=<本地测试密码> \
  CLASH_MERGE_CONFIG=$PWD/config.json PORT=18080 \
  venv/bin/python main.py
# curl http://127.0.0.1:18080/health
# 浏览器打开 http://127.0.0.1:18080/admin （会弹 Basic Auth）
```

本地运行时，把 `config.json` 里的 `output_path` 删掉（默认写到 `./output/jay_filtered.yaml`），
`mihomo_bin` / `mihomo_workdir` 改成本机路径。`subscription.token` 会生成在仓库根目录，
已 gitignore。需要在管理页看到完整订阅地址时，再设 `CLASH_MERGE_PUBLIC_BASE`。

不同运行设备的 UDP、路由和运营商限制可能不同；Windows 本机结果以本机网络为准，Linux VPS 结果以服务器网络为准。
缺少 mihomo 内核时本轮检测失败，不发布未验证节点。

## 验收清单（来自需求文档）

- [ ] 最终 YAML 节点总数 = 当前配置中去重、规则预过滤、本轮连通性和可选评分过滤后的总数
- [ ] 静态节点全部进入静态分组，且其中 TCP 节点都带正确的 `dialer-proxy`
- [ ] hysteria2 前置仍在前置分组内
- [ ] 订阅地址在 Clash Verge 中刷新后可用（能拉取、能解析、链式节点能连通）
- [ ] 配置页新增订阅源后不重启，下一次执行就包含它；删除后下一次不再包含
- [ ] 改执行间隔后下一次计划执行时间随之变化
- [ ] 通知开关关掉后不再发企业微信、打开后恢复发送
- [ ] 任一订阅拉取失败 / 解析 0 节点 / 转换失败时，不覆盖上一次的好文件

## 待 VPS 验证（本机无法验证，见 deploy/DEPLOY.md）

- hysteria2 节点在 VPS 上能测通纯净度
- 首轮完整运行的耗时（一轮约 270 节点串行检测）
- `https://xiuyuan.9527653.xyz/subscription/<token>/jay_filtered.yaml` 在 Clash Verge 里实际订阅
- nginx 修改后 `/admin`、`/subscription/<token>/...` 正常，`/jay_filtered.yaml` 返回 404
- mihomo 在 systemd 沙箱（非 root、`RestrictAddressFamilies` 等）下检测正常


### 稳定性检测、协议过滤与节点导入

- `connectivity_rounds` 可选 `3`（默认）或 `5`。每条链路完成全部采样后按严格多数判定，分别要求至少 2/3、3/5 成功；采样间隔至少 0.5 秒，HTTP 状态必须是 200–299。报告保留每个节点的样本和成功次数，不因评分失败改变结果。
- 同一静态节点的一组样本使用同一个已验证前置；更换候选前置时重新计数，不混合不同链路的票数。多实例线程池与内核批量并发配合；关闭批量方式时使用每实例最多 8 个线程的受限线程池。
- `connectivity_skip_keywords`（后台「跳过连通性测试的节点关键字」，默认 `racknerd`）：匹配的普通节点跳过独立连通性检测，直接视为连通，仍检测纯净度，但不按纯净度过滤，分数超标或未取得分数也保留。RackNerd 仍优先作为前置候选，采用前必须通过静态节点的完整链路检测；其他跳过检测的节点不会被选作前置，静态 TCP 链路也不能跳过检测。
- `excluded_protocols` 是不输出的协议名称数组，后台可多选；排除发生在检测前，也适用于手工前置候选。纯净度、协议和连通性规则都满足后才发布。
- 订阅输入支持 HTTP(S) 订阅地址、分享链接（多个用 `|` 或换行分隔）、Clash YAML/JSON（单节点、节点数组、`proxies:` 文档），以及上述节点内容的 Base64、Markdown 代码块。支持复制文本中的 `\://`、缩进空格实体（如 `&#x20;`）、`\-` 和结构行末反斜杠；不对密码和其他字段做通用 HTML 反转义。本地节点不经过远程转换服务。
- 新增和修改会提取有效节点、跳过无效条目；新增结果显示导入节点数及跳过项数。完全没有有效节点时拒绝保存。有效节点的名称、认证、TLS 和扩展字段保留，完整配置中的规则和分组不导入。节点配置最多 1,048,576 字符、5000 个有效节点；普通订阅 URL 仍最多 2048 字符。订阅拉取使用相同的格式提取逻辑，并继续检查下载大小和最少/最多节点数。
- 分享链接解析涵盖 SS、SSR、VMess、VLESS、Trojan、Hysteria、Hysteria2/Hy2、TUIC、AnyTLS、SOCKS5、HTTP(S) 代理，以及 Snell、WireGuard、SSH、Mieru 的常用 URI 字段。无法解析或含不支持参数的链接不会导入；复杂传输、多 peer、密钥等用原生 YAML/JSON 保留全部字段。HTTP(S) 代理可使用 `http-proxy://` / `https-proxy://` 避免与订阅网址混淆。这里不会将一个协议误当成另一个协议导入。
- 原生配置覆盖所捆绑 Mihomo v1.19.15 的全部 18 种类型：`ss`、`ssr`、`socks5`、`http`、`vmess`、`vless`、`snell`、`trojan`、`hysteria`、`hysteria2`、`wireguard`、`tuic`、`ssh`、`mieru`、`anytls`，以及内核内置的 `direct`、`dns`、`reject`。后三者不是远端代理，仍适用连通性过滤。更新内核才可使用该内核新增的协议；原生字段不会被导入器删减。
- 最终节点名末尾追加 IPv4：优先本轮测得的出口 IPv4，其次已有静态 IP、服务器 IPv4、服务器域名解析的 IPv4。没有可用 IPv4 时不编造；IPv6 不追加。分组与固定前置引用同步更新，重名编号放在 IP 前面。
- 首页分别显示普通节点（不含静态）、静态节点数量，以及本轮已用时 / 预计总用时。预计值参考上一轮或本轮进度，会随重试调整，并非完成时间保证。
- 新增区支持多条 HTTP(S) 订阅地址，用换行或 `|` 分隔；每条保存为独立订阅源，沿用填写的名称。与节点分享链接或配置分开提交；整批通过格式、重复和总量校验后一起保存，失败时不写入任何来源。立即执行只触发一轮检测。
- 新增区可选择「仅保存，不执行」或「新增并立即执行」。接口 `POST /api/subscriptions` 的 `run_now` 默认 `false`，只保存，不启动检测、不改变已有执行计划；显式传 `true` 才尝试立即执行，返回 `added_subscriptions` 表示新增来源数。已保存且启用的来源从下一轮生效。
- 来源内容是唯一依据，改名或停用后也不能重复添加；新增、批量新增和修改来源使用相同去重规则。忽略首尾空白，保留订阅地址的路径、查询参数和令牌；本地节点按导入后的内容比较，忽略 JSON 字段顺序，并兼容旧配置中直接保存的分享链接。
- 点击「订阅源」标题旁的文档图标，可查看增删接口、Cookie 认证、字段、错误响应和当前服务地址的 curl 示例，支持复制。弹窗顶部的「下载 Markdown」将当前文档导出为 UTF-8 编码的 `subscription-api.md`，保留参数表格、请求与响应代码块；示例自动填入当前服务地址及固定 Cookie 凭据，仅登录管理页后可获取。
- 页面使用 `/api/status?summary=true` 和精简配置摘要；来源摘要展示前 160 字符，点击「查看完整内容」按需读取、展示和复制已保存的完整地址或节点配置（JSON 自动缩进）。详情接口 `GET /api/subscriptions/{id}` 需要管理员登录且禁止缓存；自动刷新不重复拉取完整内容。诊断报告仍保存在数据目录 `state.json`，接口默认完整形式保留兼容性。

### 订阅源增删接口

两个接口均接收 JSON 请求体，以完整来源 `url` 为依据，无需查询内部 ID；默认只保存，下轮执行时生效，不启动检测或更改现有执行计划。

| 操作 | 接口 | JSON 参数 | 成功结果 |
| --- | --- | --- | --- |
| 新增 | `POST /api/subscriptions` | `url` 必填；`name` 可选，最多 100 字符；`run_now` 可选，默认 `false` | HTTP 200，`added_subscriptions` 为新增数量 |
| 按来源删除 | `DELETE /api/subscriptions` | `url` 必填，每次指定一个完整来源；本地节点可用原导入内容或已保存配置 | HTTP 200，`deleted_subscriptions` 为删除数量；始终只保存 |

新增支持多条 HTTP(S) 地址（换行或 `|` 分隔），整批校验成功后一起保存。重复来源返回 400；删除不存在的来源返回 404；若旧配置含有重复来源，按来源删除会移除所有匹配项。两个接口只影响来源列表，不直接更新已发布的订阅文件。

这两个接口使用固定 Cookie `clash_merge_source_auth`，无需 HTTP Basic 用户名密码，也不需要先登录。请求必须携带 `X-Requested-With: XMLHttpRequest` 和 `Content-Type: application/json`。以下为 Bash 示例，请将 `SOURCE_API_TOKEN` 替换为管理页接口文档显示的凭据：

```bash
curl --request POST 'https://YOUR_SERVER/api/subscriptions' \
  --cookie 'clash_merge_source_auth=SOURCE_API_TOKEN' \
  --header 'X-Requested-With: XMLHttpRequest' \
  --header 'Content-Type: application/json' \
  --data '{"url":"https://example.com/sub?token=YOUR_TOKEN","name":"备用订阅"}'

curl --request DELETE 'https://YOUR_SERVER/api/subscriptions' \
  --cookie 'clash_merge_source_auth=SOURCE_API_TOKEN' \
  --header 'X-Requested-With: XMLHttpRequest' \
  --header 'Content-Type: application/json' \
  --data '{"url":"https://example.com/sub?token=YOUR_TOKEN"}'
```

服务首次启动时用安全随机数生成 32 字节（256 位）凭据，保存到 `config.json` 同目录的 `subscription-api.token`（服务器上为 `/var/lib/clash-merge/subscription-api.token`，权限 0600），后续启动读取同一个值。该凭据与发布订阅的访问令牌独立，不能用来访问其他管理接口。凭据不写入代码或配置文件，不提交到仓库；删除凭据文件后重启会重新生成，旧值失效。

登录后的 `/admin` 和 `/api/config` 会给浏览器设置这个 Cookie（HttpOnly、SameSite=Strict、路径 `/api/subscriptions`，公网 HTTPS 下带 Secure），因此管理页新增操作照常可用。`GET /api/config` 仅向已登录管理员返回 `subscription_api_auth`，用于文档示例及 Markdown 下载。管理页及其他接口仍使用原有管理员登录；桌面版仍只允许本机访问。

成功响应包含 `ok: true`、`saved_only: true`、`run_started: false`、`next_run`（原计划时间）和增删数量。新增显式传 `run_now: true` 时改为返回实际执行结果。错误格式为 `{"detail":"说明"}` 或 `{"errors":["字段：说明"]}`；400 为参数无效、重复或超出限制，401 为 Cookie 缺少或无效，403 为缺少请求头或桌面来源校验失败，503 为接口 Cookie 凭据不可用。

原按 ID 删除接口 `DELETE /api/subscriptions/{id}` 仍可用，默认也只保存；显式加 `?run_now=true` 才尝试立即执行，管理页的删除按钮使用此参数。

验证：`python -m unittest discover -s tests -q`；`python scripts/verify_connectivity.py [mihomo路径]`；`python scripts/verify_stability.py [mihomo路径]`；`python scripts/verify_protocol_import.py [mihomo路径]`。后两项用真实内核验证 3/5 次采样投票和全部 18 种原生协议配置。
