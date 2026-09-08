# vk-ssl-auto-deploy-go

SSL 证书自动部署工具 - Go 语言版本

## 功能特性

- 从 SSL 平台自动拉取证书
- 检查本地证书有效期（<14 天自动更新）
- 保存证书为 .crt, .key, .pem 三种格式
- 自动重载 Nginx 配置
- Web 管理后台
- 终端中文数字菜单与命令行管理（与 Web 共用后台服务）
- 安装、升级、证书处理与 ZIP 下载进度提示
- 实时日志推送
- 证书回调接收接口（可通过开关启用/关闭）
- IP 白名单验证
- 每日定时任务自动执行

## 快速安装

### Linux 一键安装（推荐）

```bash
curl -fsSL https://gitee.vk168.top/vk168/vk-ssl-auto-deploy-go/raw/master/install.sh | bash
```

安装和更新的脚本、版本信息及可执行文件默认通过 `gitee.vk168.top` 代理下载入口获取。

脚本会自动完成以下操作：

- 检测 CPU 架构（amd64 / arm64）
- 下载对应版本的可执行文件到 `/vk-ssl` 目录
- 配置 systemd 服务并设置开机自启
- 启动服务（默认端口 16001）
- 服务通过健康检查后，自动检测 Nginx 并执行配置测试，测试通过才保存 Nginx 路径
- 在交互终端中安装成功后，自动进入 `vk-ssl` 中文数字菜单

安装时已有的 Nginx 路径会保留。未检测到 Nginx、配置测试失败或路径保存失败时，会提示手动设置，不影响程序安装成功；可运行 `vk-ssl`，进入“6. Nginx管理 → 1. 设置 Nginx 目录”。

如果检测到已有 **3.0.0 或以上版本**，会自动执行升级流程：保持旧服务运行并下载新版本，检查下载长度和程序版本，备份并替换程序，再重启服务。新服务通过接口及版本检查后才报告成功；失败时尝试恢复旧程序及原来的运行状态。已有 systemd 服务配置会保留。

**低于 3.0.0 的旧版本禁止自动升级，必须手动卸载旧程序后重新安装。** Web、终端和脚本会提示重装；脚本还会把提示写入旧后台能够读取的更新状态文件。版本无法识别时也会拒绝覆盖。`v` 前缀受支持，`3.0.0-rc.1` 等 3.0.0 预发布版本仍需手动重装。

安装完成后常用命令：

```bash
systemctl status vk-ssl-auto-deploy    # 查看状态
journalctl -u vk-ssl-auto-deploy -f    # 查看日志
systemctl restart vk-ssl-auto-deploy   # 重启服务
systemctl stop vk-ssl-auto-deploy      # 停止服务
```

### 旧版本手动卸载后重新安装

以下步骤适用于标准 root 安装。保留原配置、证书、Nginx 配置备份及部署记录，只卸载服务和移走旧可执行文件。**自定义配置文件、`certSaveDir` 或 Nginx 配置位于其他目录时，请先单独备份这些文件。**

先备份（请在同一个 shell 中依次执行）：

```bash
backup_dir=$(mktemp -d /root/vk-ssl-backup.XXXXXX)
cp -a /vk-ssl "$backup_dir/program"
if [ -d /vk-cert ]; then cp -a /vk-cert "$backup_dir/certificates"; fi
if [ -f /etc/systemd/system/vk-ssl-auto-deploy.service ]; then
  cp -a /etc/systemd/system/vk-ssl-auto-deploy.service "$backup_dir/service"
fi
systemctl cat vk-ssl-auto-deploy > "$backup_dir/service-effective.txt"
printf '备份目录：%s\n' "$backup_dir"
```

确认备份成功后，停止并注销服务，再移走旧程序：

```bash
systemctl stop vk-ssl-auto-deploy
systemctl disable vk-ssl-auto-deploy
rm -f /etc/systemd/system/vk-ssl-auto-deploy.service
systemctl daemon-reload
mv /vk-ssl/vk-ssl-auto-deploy "$backup_dir/vk-ssl-auto-deploy.old"
rm -f /usr/local/bin/vk-ssl
```

必须移走旧可执行文件；只删除服务文件后直接运行安装脚本，仍会被旧版检查拦截。不要删除整个 `/vk-ssl` 或 `/vk-cert` 目录。

标准安装直接重新安装 3.0.0 或以上版本：

```bash
curl -fsSL https://gitee.vk168.top/vk168/vk-ssl-auto-deploy-go/raw/master/install.sh | bash
```

如果原服务使用自定义端口、工作目录或 `-config` 参数，应在重新安装前恢复已备份的服务文件，并给安装脚本传入对应的健康检查地址和**绝对配置路径**。例如：

```bash
cp -a "$backup_dir/service" /etc/systemd/system/vk-ssl-auto-deploy.service
curl -fsSL https://gitee.vk168.top/vk168/vk-ssl-auto-deploy-go/raw/master/install.sh |
  VK_SSL_HEALTH_ADDR=http://127.0.0.1:18001 VK_SSL_CONFIG_PATH=/custom/config.json bash
```

安装完成后检查 `systemctl status vk-ssl-auto-deploy` 和管理后台，确认配置、证书和部署记录保留。备份目录留存，确认运行正常后自行归档。

### 手动安装

如果不想使用一键脚本，也可以手动安装：

1. 从 [Releases](https://gitee.vk168.top/vk168/vk-ssl-auto-deploy-go/releases) 页面下载对应平台的可执行文件：

   - `vk-ssl-auto-deploy-linux-amd64` - Linux x86_64
   - `vk-ssl-auto-deploy-linux-arm64` - Linux ARM64

2. 运行：

```bash
chmod +x vk-ssl-auto-deploy-linux-amd64
./vk-ssl-auto-deploy-linux-amd64 -port 16001
```

## 终端管理

在交互终端中运行 `install.sh`（包括 `curl ... | bash`）成功后，会自动进入 `vk-ssl` 中文数字菜单，无需再次输入命令。菜单通过 `/dev/tty` 读取键盘输入，并使用安装时的配置路径和后台地址；进入菜单前会释放安装锁，选择 `0` 即可退出。重复运行安装命令升级后也会自动进入菜单。

通过 `update.sh` 或后台发起升级、没有可用终端、输出重定向到文件时，脚本完成后直接结束，不会等待菜单输入。以后仍可随时输入 `vk-ssl` 进入终端管理。

终端通过已安装的后台服务管理证书，无需浏览器，也无需向公网开放端口。默认连接 `http://127.0.0.1:16001`；后台未启动时，先运行 `vk-ssl service start`。配置、证书、定时任务和部署记录与 Web 共用。

### 常用命令

```bash
vk-ssl                                # 中文数字菜单
vk-ssl status                         # 后台版本、连接与定时任务
vk-ssl config show                    # 查看完整配置，密钥和口令明文显示
vk-ssl config key                     # 配置 API Key，首次设置后自动获取证书（config edit 同义）
vk-ssl nginx setup                    # 设置 Nginx 目录，回车自动检测
vk-ssl nginx setup --auto             # 自动检测并测试，未配置时保存路径（无需交互）
vk-ssl cert list                     # 本机证书列表，显示统一序号
vk-ssl cert list --filter example.com # 按域名过滤，保留原序号
vk-ssl cert update                    # 获取最新证书，成功后显示本机证书列表
vk-ssl nginx detect                   # 检测 Nginx 路径
vk-ssl nginx test                     # 测试已配置的 Nginx
vk-ssl nginx deploy                   # 显示本机证书，输入名称或序号后选择站点
vk-ssl nginx deploy example.com       # 指定证书名称并选择站点
vk-ssl nginx deploy 2                 # 使用本机证书列表中的序号
vk-ssl nginx records                  # 查看部署记录
vk-ssl nginx restore 记录ID           # 还原记录
vk-ssl nginx delete 记录ID            # 删除记录
vk-ssl logs                          # 最近100条服务日志
vk-ssl logs --follow                  # 持续查看日志
vk-ssl upgrade --check                # 检查新版本
vk-ssl upgrade                       # 确认后升级并跟踪进度
vk-ssl service status                 # systemd 服务状态
vk-ssl service start                  # 启动
vk-ssl service stop                   # 停止
vk-ssl service restart                # 重启
vk-ssl --help
```

`证书名`使用 `cert list` 中的名称，不带 `.crt` 等扩展名。本机证书列表和两个部署入口均按证书名排序并生成一致的序号；筛选不会重新编号。部署时先显示完整列表，可以输入证书名或序号，选择以本次显示的列表为准。证书新增或删除后，以最新列表的序号为准。证书 ZIP 请在 Web 管理后台下载。

终端菜单第 **2** 项为“配置 API Key”，只输入一次 API Key 即完成；回车保留当前值，单独输入 `-` 清空。“设置 Nginx 目录”位于“6. Nginx管理”的第 **1** 项，回车或输入 `auto` 会自动检测并保存 Nginx 可执行文件路径，也可手动输入如 `/usr/sbin/nginx` 的路径。检测失败时保留原配置。

API Key 从空值首次设置为非空值并保存成功后，会自动获取最新证书；获取成功后自动显示带序号的本机证书列表。修改已有 API Key、回车保留或清空时不会触发获取。菜单“获取最新证书”和 `cert update` 命令成功后也会自动显示本机证书列表；获取失败或停止等待时，显示对应提示。

第 **3** 项为“获取最新证书”，第 **4** 项为“本机证书列表”，第 **5** 项为“部署证书到 Nginx”。后续依次为 6 Nginx 管理、7 查看运行日志、8 程序升级、9 服务管理，退出仍为 0。Nginx 管理中的“部署证书”保留，两个入口使用相同流程。

安装脚本通过 `nginx setup --auto` 完成无交互配置：仅在尚未设置 Nginx 路径时检测，使用检测到的路径执行 `nginx -t`，通过后保存。检测、测试或保存失败不会写入未经验证的路径；保存时读取最新配置，保留 API Key、证书目录等其他设置。

部署时先显示带编号的站点及匹配情况，再选择部署范围：**1 只部署完全匹配的站点**（回车默认）、**2 部署完全匹配+部分匹配的站点**、**3 自定义输入站点编号**。仅选择 3 时再输入逗号分隔的站点编号，例如 `1,3`。部分匹配站点默认不选中，不匹配站点不能选择；没有完全匹配站点时，也不会自动改选部分匹配站点。部署前的最终确认显示 `[Y/n]`，直接回车即继续部署，输入 `n` 取消。

终端仅支持修改 API Key 和 Nginx 目录，其他配置请在 Web 管理后台修改；不再提供完整配置文件提交命令 `config apply`。设置其中一项会保留其余配置。所有终端输入正常回显，API Key 当前值和 `config show` 的配置查看结果均明文显示。

### 自动化与自定义地址

```bash
# 参数可放在子命令前后
vk-ssl --addr http://127.0.0.1:18001 --config /custom/config.json status

# 脚本调用显式选择站点并确认
vk-ssl nginx deploy example.com --all-matched --baota auto --yes
vk-ssl nginx restore 记录ID --yes
vk-ssl upgrade --yes
```

`--baota auto|on|off` 控制宝塔证书目录同步。`auto` 沿用 Web 的环境识别及映射冲突检查；完全匹配站点默认选中，部分匹配可在交互模式选择，不匹配站点不可部署。后端在实际部署前仍会重新扫描和验证站点。

非交互调用不会读取菜单或确认输入。部署、还原、删除记录及升级需要 `--yes`；非交互部署还必须提供 `--all-matched`。退出码：成功 `0`，执行失败 `1`，参数错误 `2`。`--timeout 2m` 控制单次 HTTP 请求超时，不是后台证书任务的总时限。

按 `Ctrl+C` 停止日志查看或任务等待，已经提交的后台任务继续执行。终端会打印任务编号；后台进程保留最近 20 个证书任务。后台重启后旧任务结果不再可查，此时明确报告“结果无法确认”。任务查询接口为 `GET /admin/api/cert/tasks/任务编号`，使用与其他管理接口相同的 `X-Password` 认证。

终端只读获取本机配置文件中的口令，配置变更通过后台接口提交。新保存的配置文件仅文件所有者可读写；标准 root 安装可使用 `sudo vk-ssl`。手动安装可运行 `./vk-ssl-auto-deploy cli`；原程序不加 `cli` 时仍启动后台。Windows 可运行 `vk-ssl-auto-deploy.exe cli --config 路径 status` 等后台管理命令；systemd 服务管理、系统日志和自动升级仅支持 Linux。

### 下载进度和更新状态

- 安装和升级按真实下载字节数显示百分比，curl、wget 均支持；重定向以最终 GET 响应的长度为准。
- 批量证书拉取按已处理数量显示百分比，并区分成功和失败。任何下载、保存、Nginx 重载或回调失败都会影响最终结果。
- Web 管理后台下载证书 ZIP 时显示接收进度。
- 总大小未知时显示“大小未知、已下载量”，传输成功结束后显示 100%，不模拟百分比。
- 交互终端原地刷新，重定向输出不含颜色和回车覆盖，已知总大小时按每增加 10% 输出一行。

下载 100% 后还会进行程序检查、替换与服务重启。Web 和终端只有在本次更新状态完成且后台版本符合预期时才报告升级成功。更新由独立的 systemd 临时服务运行，主服务重启不会结束更新脚本。安装和升级共用进程锁，避免同时替换程序。

更新状态仍保存在 `/tmp/vk-ssl-auto-deploy-update.state.json`，增加 `taskId` 标识本次更新；Web/终端发起的更新日志位于 `/tmp/vk-ssl-auto-deploy-update.log`。也可使用 `journalctl -u vk-ssl-auto-deploy-update` 查看更新服务日志。

手动执行升级脚本或重复安装时，自定义部署可通过 `VK_SSL_HEALTH_ADDR` 和 `VK_SSL_CONFIG_PATH` 指定服务检查地址及配置路径；从后台发起更新会自动传入当前地址和配置路径。

本次发布版本为 **3.0.0**。发布时先上传包含修复及 `cli` 功能的 amd64、arm64 Release 程序，再同步发布版本元数据和脚本；安装脚本会拒绝低于 3.0.0 或无法识别的目标版本。后续 3.0.0 及以上版本继续使用现有自动升级流程。

安装后的 Nginx 自动配置依赖新版程序中的 `nginx setup --auto` 命令。发布这项改动时，也应先上传支持该命令的 Release 程序，再发布安装脚本。

## 管理后台使用说明

### 访问管理后台

打开浏览器访问：`http://服务器IP:16001/admin`

首次访问，系统会弹出身份验证窗口要求输入访问口令。

- **初始口令**：`admin@123456`
- 必须开放服务器的 16001 端口，否则无法进入证书管理后台

### 操作面板

位于页面左上角，包含核心操作入口：

#### 配置管理

点击「配置管理」按钮打开配置弹窗，分为基本配置和高级配置两部分。

**基本配置：**

| 配置项           | 说明                                                         |
| ---------------- | ------------------------------------------------------------ |
| **API Key**      | API 密钥，用于从平台拉取证书，不使用主动拉取功能时可留空     |
| **证书保存目录** | 证书文件的本地保存路径（必填），如 `/vk-cert`                |
| **Nginx 路径**   | Nginx 可执行文件的绝对路径，留空则证书更新后不自动重载 Nginx |

Nginx 路径支持两个辅助操作：

- **自动获取**：点击后系统自动检测服务器上的 Nginx 安装路径并填入
- **测试**：点击后对填入的 Nginx 路径执行配置检查（`nginx -t`），验证路径是否正确

**高级配置**（默认折叠，点击展开）：

| 配置项               | 说明                                                                                               |
| -------------------- | -------------------------------------------------------------------------------------------------- |
| **登录口令**         | 管理后台的访问口令，右侧「重置」按钮可自动生成 32 位随机口令，修改后本地缓存自动同步               |
| **域名过滤**         | 留空即可                                                                                           |
| **回调命令**         | 每行填写一条命令，证书更新成功后会依次执行这些命令，如果已配置 Nginx 路径，此处一般留空即可        |
| **开启证书接收 API** | 开关控制，开启后才允许通过回调接口接收第三方推送的证书                                             |
| **IP 白名单**        | 仅在开启证书接收 API 后显示，允许调用回调接口的 IP 地址，支持单 IP 或 CIDR 格式，留空则允许所有 IP |

填写完毕后点击「保存配置」即可生效。

#### 更新证书

点击「更新证书」按钮可立即触发一次证书更新任务。系统会：

1. 通过 API Key 从 SSL 证书平台拉取最新证书列表
2. 对比本地证书有效期，自动更新剩余不足 14 天的证书
3. 将证书保存为 `.crt`、`.key`、`.pem` 三种格式到指定目录
4. 自动重载 Nginx（若配置了 Nginx 路径）
5. 执行回调命令（若配置了）

执行过程会实时显示在页面底部的运行日志区域。

#### 证书接收 API 地址

操作面板下方展示了一个证书接收回调地址，格式为 `http://服务器IP:端口/api/cert/callback`。

点击「复制」按钮可将地址复制到剪贴板。此地址用于接收其他第三方平台主动推送的证书数据，收到推送后系统会自动保存证书并重载 Nginx。

> **注意：** 需要在配置管理的高级配置中开启「证书接收 API」开关，此接口才会生效。未开启时接口会返回 403 拒绝。

#### 服务器连接状态

显示当前浏览器与服务器的连接状态：

- **已连接**（绿色圆点）：实时日志推送正常
- **未连接**（红色圆点）：连接断开，系统会每 5 秒自动重连

### 定时任务状态

位于页面右上角，展示自动更新任务的运行信息：

| 项目         | 说明                                                    |
| ------------ | ------------------------------------------------------- |
| **任务描述** | 定期主动拉取最新 SSL 证书                               |
| **执行时间** | 每天的定时执行时间点                                    |
| **下次执行** | 距离下次执行的倒计时，精确到秒                          |
| **任务状态** | 「空闲中」表示无任务运行，「执行中...」表示正在更新证书 |

### 本地证书列表

位于页面中部，展示证书保存目录中所有已下载证书的信息：

| 列           | 说明                                                                    |
| ------------ | ----------------------------------------------------------------------- |
| **域名**     | 证书绑定的域名                                                          |
| **过期时间** | 证书的到期日期                                                          |
| **剩余天数** | 距离过期还有多少天                                                      |
| **状态**     | 「正常」（绿色）/ 「即将过期」（黄色，剩余 ≤14 天）/ 「已过期」（红色） |

列表默认按剩余天数升序排列，即将过期的排在最前面。支持通过顶部搜索框按域名关键词过滤，点击「刷新证书列表」可重新加载。

每个证书提供两个操作按钮：

#### 下载

点击「下载」按钮将该域名的证书文件打包为 `.zip` 下载到本地。

#### 部署到 Nginx

点击「部署」按钮可将证书一键部署到 Nginx 站点：

1. 系统自动扫描 Nginx 配置文件，识别所有 `server` 块
2. 弹窗展示扫描结果，分为两组：
   - **匹配的站点**：`server_name` 与证书域名匹配的站点，默认勾选
   - **其他站点**：未匹配的站点，点击标题可展开查看（仅展示，不可勾选）
3. 每个站点显示域名、配置文件路径、是否已配置 SSL、是否已设置自动续期
4. 勾选需要部署的站点后点击「部署并自动续期」
5. 系统会自动备份原配置文件，写入 SSL 证书路径，并重载 Nginx

部署完成后，该站点的证书会被纳入自动续期管理，后续证书更新时自动同步。

**同步到宝塔证书目录**：在 Linux 上，系统会组合检查 Nginx 真实路径、可读取的 `BT-Panel` 文件、面板端口文件或 `bt` 服务文件，以及宝塔 Nginx 站点配置目录。仅当标准宝塔环境得到确认，默认选中的站点全部具有可识别的 `/www/wwwroot/<站点名>` 根目录，且映射冲突检查通过时，才会默认勾选此开关。无默认选中站点、混合非标准根目录、存在冲突或无法确认环境时不会自动勾选。

自动识别仅设置弹窗初始状态，用户仍可手动开启或关闭，后续更改站点选择不会覆盖开关状态。开启后会为可识别的站点在 `/www/server/panel/vhost/cert/<站点名>/` 下建立 `fullchain.pem` 和 `privkey.pem` 证书映射；不支持的根目录会跳过。非标准安装和 Windows 环境不自动识别，手动开启仍按上述固定目录尝试同步。

其他站点已经引用该宝塔目录的证书或私钥时，属于正常的共享证书配置，不会提示映射冲突，也不要求重新勾选这些站点。同步会更新共享目录，引用它的站点随之使用更新后的证书；仅所选站点的 Nginx 配置文件会被改写。

部署前仍会重新扫描全部站点（包含页面隐藏的默认站点）：若未选中站点共用同一宝塔根目录，但没有明确使用该目录的共享证书，或其证书配置未能完整解析、路径含变量/相对路径而无法确认映射关系，将在修改文件前拒绝同步。此时可关闭同步开关，仅部署所选站点的 Nginx 证书配置。

证书引用检查支持 `nginx -T` 输出中的嵌套和 `*` 通配符 `include`，以及制表符、多行和同行多条指令。共享的包含文件会按每个引用站点分别检查；包含文件缺失、循环引用、使用无法确认的 `?` 或字符类通配符、配置解析不完整时不会放行同步。

### 运行日志

位于页面底部，实时展示系统运行日志：

- 白色：普通信息
- 绿色：操作成功
- 黄色：警告信息
- 红色：错误信息

每条日志带有时间戳，最多保留最近 500 条。点击「清空运行日志」可清除当前显示的日志。

## 配置说明

配置文件 `config.json` 可通过管理后台界面修改，也可以手动编辑：

```json
{
  "key": "你的API密钥",
  "certSaveDir": "/vk-cert",
  "nginxDir": "/www/server/nginx/sbin/nginx",
  "domains": [],
  "callbackCommand": [],
  "password": "admin@123456",
  "enableAPI": false,
  "callbackIpWhitelist": []
}
```

| 字段                  | 说明                                                 |
| --------------------- | ---------------------------------------------------- |
| `key`                 | SSL 平台的 API 密钥，不使用主动拉取功能时可留空      |
| `certSaveDir`         | 证书保存目录                                         |
| `nginxDir`            | Nginx 可执行文件路径（留空则不重载 Nginx）           |
| `domains`             | 指定需要拉取的域名列表（留空则处理所有）             |
| `callbackCommand`     | 证书更新后执行的命令                                 |
| `password`            | 管理后台访问口令                                     |
| `enableAPI`           | 是否开启证书接收 API（`true`/`false`，默认 `false`） |
| `callbackIpWhitelist` | IP 白名单，仅在 `enableAPI` 为 `true` 时生效         |

## 命令行参数

```
-port    服务端口（默认：16001）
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
git clone https://gitee.com/vk168/vk-ssl-auto-deploy-go.git
cd vk-ssl-auto-deploy-go

# 下载依赖
go mod tidy

# 构建Linux版本
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o vk-ssl-auto-deploy ./cmd/server
```

### Windows 构建

双击运行 `build.bat` 即可自动构建多平台版本。

## 开发验证

```bash
go test ./...
go vet ./...
node --test web/admin_test.js
bash -n install.sh update.sh
python scripts/test_installer.py --bash /bin/bash -v
```

安装测试使用本机 HTTP 下载服务、临时目录和模拟 systemd 命令，覆盖重定向下载、未知长度、下载中断、版本不符、升级回滚及锁冲突，不会更改实际安装。测试环境没有 wget 时，该分支通过传输适配器验证参数及响应头处理；真实 Linux/systemd 与 wget 环境还应执行发布前验收。

## 联系方式

如有问题，请联系 QQ：370725567
