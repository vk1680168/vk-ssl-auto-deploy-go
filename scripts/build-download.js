// Build a static download directory without copying local configuration or certificates.
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const { version, downloadBase } = require('../package.json')

const root = path.resolve(__dirname, '..')
const base = (process.argv[2] || process.env.VK_SSL_DOWNLOAD_BASE || downloadBase).replace(/\/+$/, '')
if (!/^https?:\/\/[A-Za-z0-9._-]+(:[0-9]+)?(\/[A-Za-z0-9._~/-]*)?$/.test(base)) {
  throw new Error('下载根地址应为 http(s)://域名[:端口][/目录]')
}
if (!/^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$/.test(version)) {
  throw new Error('package.json 版本号无效')
}

const output = path.join(root, 'releases', 'download-' + version)
const binaries = path.join(output, 'releases', version)
fs.mkdirSync(binaries, { recursive: true })
const buildTime = new Date().toISOString().slice(0, 19).replace('T', '_')
for (const arch of ['amd64', 'arm64']) {
  const file = path.join(binaries, 'vk-ssl-auto-deploy-linux-' + arch)
  console.log('构建', file)
  execFileSync('go', [
    'build', '-trimpath', '-ldflags', `-s -w -X main.Version=${version} -X main.BuildTime=${buildTime} -X vk-ssl-auto-deploy-go/internal/service.defaultDownloadBase=${base}`,
    '-o', file, './cmd/server'
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, CGO_ENABLED: '0', GOOS: 'linux', GOARCH: arch } })
}

for (const name of ['install.sh', 'update.sh']) {
  const script = fs.readFileSync(path.join(root, name), 'utf8').replace(/\r\n/g, '\n')
  const marker = /^DEFAULT_DOWNLOAD_BASE='[^']*'$/m
  if (!marker.test(script)) throw new Error(name + ' 缺少下载根地址配置')
  fs.writeFileSync(path.join(output, name), script.replace(marker, `DEFAULT_DOWNLOAD_BASE='${base}'`))
}
fs.writeFileSync(path.join(output, 'package.json'), JSON.stringify({ version }, null, 2) + '\n')
console.log('上传此目录中的文件，最后上传 package.json：', output)
console.log(`curl -fsSL ${base}/install.sh | bash`)
const primary = 'https://gitee.vk168.top'
const cdn = 'https://gitee.cdn.vk168.top'
if (base === primary || base === cdn) {
  const alternate = base === primary ? cdn : primary
  console.log(`curl -fsSL ${alternate}/install.sh | VK_SSL_DOWNLOAD_BASE=${alternate} bash`)
}
