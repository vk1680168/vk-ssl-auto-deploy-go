#!/usr/bin/env bash
# Shared installation/upgrade transaction; never reads interactive input.
set -Eeuo pipefail
INSTALL_DIR="${VK_SSL_INSTALL_DIR:-/vk-ssl}"
UNIT_DIR="${VK_SSL_UNIT_DIR:-/etc/systemd/system}"
COMMAND_DIR="${VK_SSL_COMMAND_DIR:-/usr/local/bin}"
STATE_DIR="${VK_SSL_STATE_DIR:-/tmp}"
LOCK_PATH="${VK_SSL_LOCK_PATH:-/run/lock/vk-ssl-auto-deploy-maintenance.lock}"
PACKAGE_URL="${VK_SSL_PACKAGE_URL:-https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/package.json}"
RELEASE_BASE="${VK_SSL_RELEASE_BASE:-https://gitee.com/vk168/vk-ssl-auto-deploy-go/releases/download}"
SERVICE=vk-ssl-auto-deploy
BIN="$INSTALL_DIR/$SERVICE"
UNIT="$UNIT_DIR/$SERVICE.service"
LAUNCHER="$COMMAND_DIR/vk-ssl"
STATE="$STATE_DIR/vk-ssl-auto-deploy-update.state.json"
LOG="$STATE_DIR/vk-ssl-auto-deploy-update.log"
MODE=install
if [ "${1:-}" = --update ]; then MODE=update
elif [ "$#" -ne 0 ]; then echo "用法: bash install.sh [--update]" >&2; exit 2
fi
die() { echo "[ERROR] $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "请使用 root 运行"
[ "$(uname -s)" = Linux ] || die "仅支持 Linux systemd 环境"
for cmd in systemctl flock mktemp sed head tr wc grep tee; do
    command -v "$cmd" >/dev/null || die "缺少命令: $cmd"
done
systemctl show --property=Version >/dev/null || die "systemd 未运行"
if command -v curl >/dev/null; then DOWNLOADER=curl
elif command -v wget >/dev/null; then DOWNLOADER=wget
else die "请先安装 curl 或 wget"
fi
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "仅支持 amd64 / arm64" ;;
esac
exec 9>"$LOCK_PATH"
flock -n 9 || die "其他安装、升级或维护操作正在执行，请稍后再试"
mkdir -p "$INSTALL_DIR" "$UNIT_DIR" "$COMMAND_DIR" "$STATE_DIR"
[ ! -L "$LOG" ] || die "日志路径不能是符号链接"
: > "$LOG"
WORK="$(mktemp -d "$INSTALL_DIR/.install.XXXXXX")"
NEW="$WORK/candidate"
BACKUP=""
WAS_ACTIVE=false
HAD_UNIT=false
HAD_LAUNCHER=false
BIN_CHANGED=false
UNIT_CREATED=false
LAUNCHER_CHANGED=false
SERVICE_TOUCHED=false
DOWNLOAD_PID=""
TOTAL=0
FAIL_MESSAGE="安装初始化失败"
[ ! -f "$UNIT" ] || HAD_UNIT=true
if systemctl is-active --quiet "$SERVICE"; then WAS_ACTIVE=true; fi
if [ -e "$LAUNCHER" ] || [ -L "$LAUNCHER" ]; then HAD_LAUNCHER=true; fi

info() { printf '[INFO] %s\n' "$*" | tee -a "$LOG"; }
json_escape() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\n'/\\n}"
    value="${value//$'\r'/\\r}"
    value="${value//$'\t'/\\t}"
    printf '%s' "$value"
}
write_state() {
    local temp
    temp="$(mktemp "$STATE.XXXXXX")"
    printf '{"phase":"%s","percent":%s,"bytesDownloaded":%s,"totalBytes":%s,"message":"%s","updatedAt":"%s"}\n' \
        "$1" "$2" "$3" "$TOTAL" "$(json_escape "$4")" "$(date -Iseconds)" > "$temp"
    mv -f -- "$temp" "$STATE"
}
finish() {
    local rc="$1" restored=true
    trap - EXIT INT TERM
    if [ -n "$DOWNLOAD_PID" ]; then
        kill "$DOWNLOAD_PID" 2>/dev/null || true
        wait "$DOWNLOAD_PID" 2>/dev/null || true
    fi
    if [ "$rc" -ne 0 ]; then
        set +e
        if [ "$SERVICE_TOUCHED" = true ]; then systemctl stop "$SERVICE" || restored=false; fi
        if [ "$BIN_CHANGED" = true ]; then
            if [ -n "$BACKUP" ]; then
                cp -p -- "$BACKUP" "$WORK/rollback" && mv -f -- "$WORK/rollback" "$BIN" || restored=false
            else
                rm -f -- "$BIN" || restored=false
            fi
        fi
        if [ "$UNIT_CREATED" = true ]; then
            systemctl disable "$SERVICE" 2>/dev/null
            rm -f -- "$UNIT" || restored=false
        fi
        if [ "$LAUNCHER_CHANGED" = true ]; then
            if [ "$HAD_LAUNCHER" = true ]; then
                cp -p -- "$WORK/launcher.old" "$LAUNCHER" || restored=false
            else
                rm -f -- "$LAUNCHER" || restored=false
            fi
        fi
        if [ "$SERVICE_TOUCHED" = true ]; then
            systemctl daemon-reload || restored=false
            if [ "$WAS_ACTIVE" = true ]; then
                systemctl start "$SERVICE" || restored=false
                systemctl is-active --quiet "$SERVICE" || restored=false
            fi
        fi
        if [ "$restored" = true ]; then FAIL_MESSAGE="$FAIL_MESSAGE；原安装及运行状态已保留或恢复"
        else FAIL_MESSAGE="$FAIL_MESSAGE；自动恢复未完成，请检查日志和备份 $BACKUP"
        fi
        write_state error 0 0 "$FAIL_MESSAGE"
        echo "[ERROR] $FAIL_MESSAGE" | tee -a "$LOG" >&2
    fi
    # Remove only known temporary files, never recursively delete data directories.
    rm -f -- "$NEW" "$WORK/package.json" "$WORK/launcher.new" "$WORK/launcher.old" "$WORK/unit.new" "$WORK/rollback"
    rmdir -- "$WORK" 2>/dev/null || true
    exit "$rc"
}
trap 'finish $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
write_state init 0 0 "初始化安装任务"
fetch() {
    if [ "$DOWNLOADER" = curl ]; then curl -fsSL --connect-timeout 10 --max-time 600 -o "$2" "$1"
    else wget -q --timeout=60 -O "$2" "$1"
    fi
}
if [ "$MODE" = update ] && [ ! -f "$BIN" ]; then
    FAIL_MESSAGE="未检测到已安装程序，请先执行 install.sh"; die "$FAIL_MESSAGE"
fi
if [ "$HAD_LAUNCHER" = true ]; then
    FAIL_MESSAGE="vk-ssl 命令已存在且不属于本项目: $LAUNCHER"
    grep -qF '# vk-ssl managed launcher' "$LAUNCHER" || die "$FAIL_MESSAGE"
    cp -p -- "$LAUNCHER" "$WORK/launcher.old"
fi
FAIL_MESSAGE="无法获取发布版本"
fetch "$PACKAGE_URL" "$WORK/package.json"
VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$WORK/package.json" | head -n 1 | tr -d '\r')"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][a-zA-Z0-9.-]+)?$ ]] || die "无效版本号: $VERSION"
URL="$RELEASE_BASE/$VERSION/vk-ssl-auto-deploy-linux-$ARCH"
info "正在下载 v$VERSION ($ARCH)"
FAIL_MESSAGE="下载新版本失败，原程序未替换"
write_state downloading 0 0 "下载 v$VERSION"
fetch "$URL" "$NEW" &
DOWNLOAD_PID=$!
while kill -0 "$DOWNLOAD_PID" 2>/dev/null; do
    downloaded=0
    if [ -f "$NEW" ]; then downloaded="$(wc -c < "$NEW" | tr -d '[:space:]')"; fi
    write_state downloading 0 "$downloaded" "下载中（$downloaded 字节）"
    sleep 1
done
wait "$DOWNLOAD_PID"
DOWNLOAD_PID=""
[ -s "$NEW" ] || die "下载文件为空"
chmod 755 "$NEW"
FAIL_MESSAGE="候选程序验证失败，原程序未替换"
VERSION_OUTPUT="$("$NEW" -version)"
[[ "$VERSION_OUTPUT" = "vk-ssl-auto-deploy-go $VERSION "* ]] || die "候选程序版本不匹配: $VERSION_OUTPUT"
PORT="$("$NEW" -config "$INSTALL_DIR/config.json" -print-port)"
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "配置端口无效"
TOTAL="$(wc -c < "$NEW" | tr -d '[:space:]')"
write_state downloaded 100 "$TOTAL" "下载并验证完成"
if [ -f "$BIN" ]; then
    BACKUP="$BIN.bak.$(date +%Y%m%d%H%M%S).$$"
    cp -p -- "$BIN" "$BACKUP"
    info "旧程序已备份: $BACKUP"
fi
TARGET_ACTIVE="$WAS_ACTIVE"
if [ "$HAD_UNIT" = false ]; then TARGET_ACTIVE=true; fi
FAIL_MESSAGE="无法停止原服务"
if [ "$WAS_ACTIVE" = true ]; then SERVICE_TOUCHED=true; systemctl stop "$SERVICE"; fi
# Stop only our own service. Never terminate unrelated port owners.
FAIL_MESSAGE="端口 $PORT 已被其他程序占用，请调整配置中的 port 后重试"
if command -v ss >/dev/null; then
    listeners="$(ss -H -ltn "sport = :$PORT")"
    [ -z "$listeners" ] || die "$FAIL_MESSAGE"
elif command -v lsof >/dev/null; then
    if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t >/dev/null 2>&1; then die "$FAIL_MESSAGE"; fi
else
    die "缺少 ss 或 lsof，无法检查端口占用"
fi
FAIL_MESSAGE="替换程序失败"
mv -f -- "$NEW" "$BIN"
BIN_CHANGED=true
if [ "$HAD_UNIT" = false ]; then
    FAIL_MESSAGE="创建 systemd 服务失败"
    cat > "$WORK/unit.new" <<EOF
[Unit]
Description=VK SSL Auto Deploy Service
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$BIN
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$WORK/unit.new"
    mv -- "$WORK/unit.new" "$UNIT"
    UNIT_CREATED=true
fi
FAIL_MESSAGE="创建终端入口失败"
cat > "$WORK/launcher.new" <<EOF
#!/bin/sh
# vk-ssl managed launcher
exec "$BIN" menu -config "$INSTALL_DIR/config.json" "\$@"
EOF
chmod 755 "$WORK/launcher.new"
LAUNCHER_TEMP="$(mktemp "$COMMAND_DIR/.vk-ssl.XXXXXX")"
if ! cp -p -- "$WORK/launcher.new" "$LAUNCHER_TEMP" || ! mv -f -- "$LAUNCHER_TEMP" "$LAUNCHER"; then
    rm -f -- "$LAUNCHER_TEMP"; die "$FAIL_MESSAGE"
fi
LAUNCHER_CHANGED=true
FAIL_MESSAGE="启动新版本失败"
SERVICE_TOUCHED=true
systemctl daemon-reload
if [ "$HAD_UNIT" = false ]; then systemctl enable "$SERVICE"; fi
if [ "$TARGET_ACTIVE" = true ]; then
    write_state restarting 100 "$TOTAL" "正在启动新版本"
    systemctl start "$SERVICE"
    sleep 2
    systemctl is-active --quiet "$SERVICE" || die "$FAIL_MESSAGE"
fi
write_state done 100 "$TOTAL" "安装/升级完成，已保留配置、证书和原运行状态"
info "安装/升级完成！版本: $VERSION"
info "终端管理: vk-ssl（普通用户使用 sudo vk-ssl）"
info "安装目录: $INSTALL_DIR"
info "后台地址: http://服务器IP:$PORT/admin"
if [ "$TARGET_ACTIVE" = false ]; then info "服务保持停止状态，可在 vk-ssl 菜单中启动"; fi
info "查看日志: journalctl -u $SERVICE -f"
