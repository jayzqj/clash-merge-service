# 节点筛选与故障回退

以下选项可写入服务的 JSON 配置。订阅源选项只影响对应的 `subscriptions` 条目。

| 选项 | 默认值 | 行为 |
| --- | --- | --- |
| 单源 `min_nodes` | 继承全局门槛 | 允许 0–5000。单节点订阅可设为 1。 |
| 单源 `backend` | false | 将该源的 TCP 节点作为后置，通过本轮测通的前置发布。 |
| `backend_keywords` | ["静态"] | 按名称识别后置，忽略大小写。空数组关闭关键词识别。HTTP 仍作为后置。 |
| `source_cache_ttl_hours` | 48 | 订阅暂时不可用时可复用最近成功的节点，仍须经过本轮筛选。 |
| `rule_cache_ttl_hours` | 168 | INI 和基础模板分别回退到最近校验成功的内容。 |
| `dynamic_exit_ttl_days` | 7 | 有标记时间的动态出口到期后重新检测。设为 0 可永久保留标记。 |
| `exit_dedup_mode` | exit_protocol | 按出口与协议去重。改为 `entry_subnet` 后再区分入口 IPv4 /24、IPv6 /48 或域名。 |
| `exit_dedup_max_per_exit` | 1 | 每组保留 1–10 条。按出口与协议分组时优先选不同入口。 |
| `purity_keep_unscored_on_rate_limit` | false | 开启后，评分服务限流或出现验证页时可保留无分节点。出口和属性筛选仍生效。 |
| `check_dns_enabled` | true | 在检测内核中启用双栈 DNS。域名入口默认优先 IPv4，保留节点显式设置。 |
| `shuffle_test_order` | true | 大批量检测时交错安排相同域名或入口网段的节点。 |

两项缓存时长设为 0 可分别关闭读写。缓存位于配置目录下的 `data/source-cache` 和 `data/rule-cache`。文件名使用地址摘要，节点内容含连接凭据，需按订阅文件保护。刷新节点计数只更新数量。

在线地区查询缺失时，服务可从 Mihomo 工作目录或项目的 `vendor` 目录读取 `Country.mmdb` 和 `geoip.metadb`。地区库只补充国家信息。出口是否稳定由本轮跨站采样和出口策略判定。
