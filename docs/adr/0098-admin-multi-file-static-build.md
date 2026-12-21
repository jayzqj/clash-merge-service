# ADR 0098: 管理端多文件静态目录构建与强 CSP

- 状态：已采纳（2026-12-20，取代 [0022-admin-single-file-build.md](0022-admin-single-file-build.md)）

## 背景
管理端功能扩展后，原单文件打包产物 `app/static/admin.html` 体积接近 3 MB，且每次请求 `/admin` 均需动态注入随机 `nonce`，导致浏览器无法缓存脚本和样式，Git 仓库也持续积累大体积构建产物。同时，Stage 1 已收敛交付形态，移除 Windows EXE 打包与桌面模式，不再需要单文件内联约束。

## 决策
1. 移除 `frontend/bundle.mjs` 与 `app/static/admin.html`；Vite 使用 `base: '/admin/'` 输出标准多文件静态目录 `app/static/admin/`（小型 `index.html` + 内容哈希 `assets/*` + 页面按需懒加载）。
2. `GET /admin` 与 `GET /admin/`（经管理端鉴权）返回 `index.html` 并强制 `Cache-Control: no-store`。
3. `GET /admin/assets/{asset_path:path}`（经管理端鉴权）使用 `Path.resolve()` 与 `relative_to()` 严格防目录穿越与符号链接逃逸，返回带 `Cache-Control: private, max-age=31536000, immutable` 的静态资源。
4. 升级 CSP 为 `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`，彻底移除内联脚本 `nonce` 与 `style-src 'unsafe-inline'`。

## 影响
- 首屏入口大幅缩小，哈希资源支持浏览器私密强缓存；
- 生产服务器依旧无需安装 Node.js；
- 反向代理 `location /admin` 天然透传 `/admin/assets/*`，无需额外配置。
