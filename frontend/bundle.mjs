import { readFileSync, writeFileSync } from 'node:fs'

const script = readFileSync('dist/admin.js', 'utf8').trim()
const style = readFileSync('dist/style.css', 'utf8').trim()
const path = '../app/static/admin.html'
if (/<\/?script\b/i.test(script) || /<\/style/i.test(style)) throw Error('Invalid inline asset')
const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Clash 合并订阅</title>
<style>${style}</style>
</head>
<body>
<div id="app"></div>
<script>${script}</script>
</body>
</html>
`
if (process.argv.includes('--check')) {
  if (readFileSync(path, 'utf8') !== html) throw Error('请运行 npm run build 同步管理页')
} else {
  writeFileSync(path, html)
}
