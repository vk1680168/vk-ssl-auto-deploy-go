# vk-ssl-auto-deploy-go

SSL 证书自动部署工具 - Go 语言版本

## 功能特性

- 从无忧 SSL 平台自动拉取证书
- 检查本地证书有效期（<14 天自动更新）
- 保存证书为 .crt, .key, .pem 三种格式
- 自动重载 Nginx 配置
- Web 管理后台
- WebSocket 实时日志推送
- 证书回调接收接口
- IP 白名单验证
- 每日定时任务自动执行

## 快速开始

### Linux 一键安装（推荐）

```bash
curl -fsSL https://gitee.com/vk1688/vk-ssl-auto-deploy-go/raw/master/install.sh | bash
```

脚本会自动完成以下操作：

- 检测 CPU 架构（amd64 / arm64）
- 下载对应版本的可执行文件到 `/vk-ssl` 目录
- 配置 systemd 服务并设置开机自启
- 启动服务（默认端口 6001）

如果检测到已有安装，会自动执行**升级流程**（备份旧版本、停止服务、下载新版本、重启服务）。

安装完成后常用命令：

```bash
systemctl status vk-ssl-auto-deploy    # 查看状态
journalctl -u vk-ssl-auto-deploy -f    # 查看日志
systemctl restart vk-ssl-auto-deploy   # 重启服务
systemctl stop vk-ssl-auto-deploy      # 停止服务
```

卸载：

```bash
systemctl stop vk-ssl-auto-deploy && systemctl disable vk-ssl-auto-deploy && rm /etc/systemd/system/vk-ssl-auto-deploy.service && systemctl daemon-reload
```

### 访问管理后台

打开浏览器访问：`http://服务器IP:6001/admin`

首次访问时在管理后台中完成配置（API 密钥、证书保存目录、Nginx 路径等）。

### 手动安装

如果不想使用一键脚本，也可以手动安装：

1. 从 [Releases](https://gitee.com/vk1688/vk-ssl-auto-deploy-go/releases) 页面下载对应平台的可执行文件：

   - `vk-ssl-auto-deploy-linux-amd64` - Linux x86_64
   - `vk-ssl-auto-deploy-linux-arm64` - Linux ARM64

2. 运行：

```bash
chmod +x vk-ssl-auto-deploy-linux-amd64
./vk-ssl-auto-deploy-linux-amd64 -port 6001
```

## 配置说明

配置文件 `config.json` 可通过管理后台界面修改，也可以手动编辑：

```json
{
  "key": "你的无忧SSL API密钥",
  "certSaveDir": "/vk-cert",
  "nginxDir": "/www/server/nginx/sbin/nginx",
  "domains": [],
  "callbackCommand": [],
  "password": "admin@123456",
  "callbackIpWhitelist": []
}
```

| 字段                  | 说明                                       |
| --------------------- | ------------------------------------------ |
| `key`                 | 无忧 SSL 平台的 API 密钥（必填）           |
| `certSaveDir`         | 证书保存目录                               |
| `nginxDir`            | Nginx 可执行文件路径（留空则不重载 Nginx） |
| `domains`             | 指定需要拉取的域名列表（留空则处理所有）   |
| `callbackCommand`     | 证书更新后执行的命令                       |
| `password`            | 管理后台访问口令                           |
| `callbackIpWhitelist` | 回调接口 IP 白名单                         |

## 命令行参数

```
-port    服务端口（默认：6001）
-host    监听地址（默认：0.0.0.0）
-config  配置文件路径（默认：可执行文件同目录下的 config.json）
-version 显示版本信息
```

## 从源码构建

### 前置要求

- Go 1.21 或更高版本

### 构建步骤

```bash
# 克隆项目
git clone https://gitee.com/vk1688/vk-ssl-auto-deploy-go.git
cd vk-ssl-auto-deploy-go

# 下载依赖
go mod tidy

# 构建Linux版本
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o vk-ssl-auto-deploy ./cmd/server
```

### Windows 构建

双击运行 `build.bat` 即可自动构建多平台版本。

## 联系方式

如有问题，请联系 QQ：370725567
