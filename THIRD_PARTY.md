# Third-party components

This distribution bundles the unmodified Mihomo v1.19.15 Windows amd64-compatible binary, renamed to `clash-merge-mihomo.exe`. Mihomo is GPL-3.0 licensed. License text is included in `licenses/MIHOMO-LICENSE` and `_internal/vendor/MIHOMO-LICENSE`.

- Mihomo source and build instructions: https://github.com/MetaCubeX/mihomo/tree/v1.19.15
- Corresponding source archive: https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.15.tar.gz
- Geodata releases and their source/license information: https://github.com/MetaCubeX/meta-rules-dat
- pystray 0.19.5 (LGPL-3.0): https://github.com/moses-palmer/pystray/tree/v0.19.5
- Pillow 11.3.0 (HPND): https://github.com/python-pillow/Pillow/tree/11.3.0
- curl_cffi 0.17.1 (MIT): https://github.com/lexiforest/curl_cffi/tree/v0.17.1
- PyInstaller 6.16.0 (GPL with bootloader exception): https://github.com/pyinstaller/pyinstaller/tree/v6.16.0

Python packages and available license texts are inventoried in `licenses/versions.txt` and `licenses/`. Python runtime is included by PyInstaller. The application source and build script are available in the Clash Merge repository so users can rebuild with modified dependencies: https://github.com/jayzqj/clash-merge-service

## Admin interface

The layout and common components under `frontend/src/components/layout/` and `frontend/src/components/common/` were adapted on 2026-12-12 from `auto-check-in/frontend` at `b4971c069f085b40ffe755760c6eb98d854dba45`. That project's notices identify [Wei-Shaw/sub2api at f53641e](https://github.com/Wei-Shaw/sub2api/tree/f53641e53c8da5efd959595c1eac696bdc0a3a57/frontend) as the original source. These files retain the upstream LGPL-3.0 notices. The changes replace the navigation and application state, simplify the dialogs, table, pagination, switches and search, and connect the components to this service. The icon component also incorporates and extends the local project's SVG paths.

The bundled page uses Vue 3.5.43 and CSS generated with Tailwind CSS 3.4.19, both under the MIT license. The repository includes the LGPL-3.0, GPL-3.0 and MIT texts in `frontend/licenses/`. The Windows ZIP includes the same texts in `licenses/frontend/`.

The modified components, build configuration and dependency lockfile are in the [Clash Merge frontend source](https://github.com/jayzqj/clash-merge-service/tree/main/frontend). To rebuild with changes, run `npm ci` and `npm run build` in `frontend/` at the matching revision. The generated file is `app/static/admin.html`. In the Windows directory distribution the corresponding file is `_internal/app/static/admin.html`.
