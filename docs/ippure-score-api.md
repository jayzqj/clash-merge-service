# IPPure 评分录入 API

## 鉴权

服务首次启动时生成独立的 256 位 API Token，保存在配置目录的 `ippure-ingest-api.token`，文件权限为 `0600`。Linux 生产路径为 `/var/lib/clash-merge/ippure-ingest-api.token`。管理员认证后可从 `GET /api/config` 的 `score_ingest_api_auth.token` 读取 Token。删除凭据文件并重启服务会生成新 Token，原 Token 随即失效。

每个写入请求同时携带 `X-IPPure-Ingest-Token` 和 `X-Requested-With: XMLHttpRequest` 请求头。

管理员可在「属性与评分缓存 → API 文档」查看和复制带当前 Token 的示例，并下载 Markdown。订阅源的「API 文档」也保留此接口说明。

## 单 IP 写入

`POST /api/ippure-scores`

```bash
curl --request POST 'https://YOUR_SERVER/api/ippure-scores' \
  --header 'X-IPPure-Ingest-Token: YOUR_TOKEN' \
  --header 'X-Requested-With: XMLHttpRequest' \
  --header 'Content-Type: application/json' \
  --data '{"scores":[{"ip":"15.164.235.124","score":62,"updated_at":"2026-12-24T20:30:00+08:00"}]}'
```

## 多 IP 批量写入

`scores` 数组支持 1–500 项。每个出口 IP 在单批内必须唯一。IP 表示节点实际访问外部站点时确认的出口 IP，订阅服务器地址不填在这里。IP 支持 IPv4 和 IPv6。评分必须是 0–100 的整数，0 是有效分数。`updated_at` 是该 IP 评分的真实采集时间，必须是带时区的 ISO 8601 时间，并且距离服务端当前时间小于 24 小时。示例时间需替换为评分实际采集时间。每条记录可以使用不同的 `updated_at`。

```bash
curl --request POST 'https://YOUR_SERVER/api/ippure-scores' \
  --header 'X-IPPure-Ingest-Token: YOUR_TOKEN' \
  --header 'X-Requested-With: XMLHttpRequest' \
  --header 'Content-Type: application/json' \
  --data '{"scores":[{"ip":"15.164.235.124","score":62,"updated_at":"2026-12-24T20:30:00+08:00"},{"ip":"112.118.155.113","score":0,"updated_at":"2026-12-24T20:35:00+08:00"}]}'
```

成功时返回 `200`，并给出接受数量 `accepted`、服务端保存时间 `saved_at`、批次最早到期时间 `expires_at` 和每条记录的 `updated_at`、`expires_at`。所有项目在同一数据库事务中写入 IPPure 精确出口评分缓存，有效期从各自 `updated_at` 起算 24 小时。再次提交同一出口会更新其评分和有效期。

录分接口只保存评分，响应包含 `refresh_on_subscription_pull=true`。Clash Verge 下次拉取 YAML 或 v2rayN 订阅时，服务端比较当前订阅和评分缓存。有分数变化时按需重新应用规则并在本次请求中返回新订阅，相同分数时直接返回现有订阅。每次录分调用不会重新生成订阅。

完整检测期间如果订阅仍需应用新分数，拉取请求返回 HTTP `503`。检测完成后再次更新订阅即可拿到新分数。


检测运行期间返回 `409`。参数错误、重复 IP 或超出批量上限返回 `400`。Token 无效返回 `401`。缺少 `X-Requested-With` 请求头返回 `403`。评分缓存不可用时返回 `503`。
