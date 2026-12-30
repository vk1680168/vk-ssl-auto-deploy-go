#!/bin/bash
set -Eeuo pipefail

INSTALL_DIR="${VK_SSL_INSTALL_DIR:-/vk-ssl}"
SERVICE_NAME="vk-ssl-auto-deploy"
BIN_NAME="vk-ssl-auto-deploy"
SERVICE_FILE="${VK_SSL_SERVICE_FILE:-/etc/systemd/system/${SERVICE_NAME}.service}"
COMMAND_PATH="${VK_SSL_COMMAND_PATH:-/usr/local/bin/vk-ssl}"
STATE_PATH="${VK_SSL_STATE_PATH:-/tmp/vk-ssl-auto-deploy-update.state.json}"
LOCK_PATH="${VK_SSL_LOCK_PATH:-/run/lock/vk-ssl-auto-deploy-update.lock}"
# 自建下载站只需提供一个根地址，单项覆盖仍优先。
DEFAULT_DOWNLOAD_BASE='https://gitee.vk168.top'
DOWNLOAD_BASE="${VK_SSL_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}"
DOWNLOAD_BASE="${DOWNLOAD_BASE%/}"
[[ "$DOWNLOAD_BASE" =~ ^https?://[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]] || { echo "[ERROR] 无效的 VK_SSL_DOWNLOAD_BASE" >&2; exit 1; }
# 只在两个官方站点之间切换，不将自建站请求转到其他域名。
alternate_base() {
  case "$1" in
    https://gitee.vk168.top) echo https://gitee.cdn.vk168.top ;;
    https://gitee.cdn.vk168.top) echo https://gitee.vk168.top ;;
  esac
}
HEALTH_ADDR="${VK_SSL_HEALTH_ADDR:-http://127.0.0.1:16001}"
CONFIG_PATH="${VK_SSL_CONFIG_PATH:-${INSTALL_DIR}/config.json}"
TASK_ID="${VK_SSL_UPDATE_TASK_ID:-$(date +%s)-$$}"
UPDATE_ONLY=false
if [ "${1:-}" = "--update-only" ]; then UPDATE_ONLY=true; shift; fi
[ "$#" -eq 0 ] || { echo "[ERROR] 未知安装参数" >&2; exit 2; }

RED='' GREEN='' YELLOW='' NC=''
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; NC=$'\033[0m'
fi
info() { printf '%s[INFO]%s %s\n' "$GREEN" "$NC" "$*" >&2; }
warn() { printf '%s[WARN]%s %s\n' "$YELLOW" "$NC" "$*" >&2; }
error() { FAILURE_MESSAGE="$*"; printf '%s[ERROR]%s %s\n' "$RED" "$NC" "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || error "请使用 root 用户运行此脚本，例如: sudo bash install.sh"
[ "$(uname -s)" = Linux ] || error "一键安装仅支持 Linux systemd 环境"
for dependency in systemctl flock; do command -v "$dependency" >/dev/null || error "未找到 $dependency"; done

mkdir -p "$(dirname "$LOCK_PATH")"
if [ "${VK_SSL_LOCK_HELD:-0}" != 1 ]; then
  exec 9>"$LOCK_PATH"
  flock -n 9 || error "其他安装或更新正在执行，请稍后重试"
fi
mkdir -p "$INSTALL_DIR" "$(dirname "$STATE_PATH")"
BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"
IS_UPGRADE=false
if [ -e "$BIN_PATH" ] || [ -L "$BIN_PATH" ]; then IS_UPGRADE=true; fi

# Keep this offline gate identical in install.sh and update.sh (both support curl | bash).
auto_update_supported() {
  local pattern='^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  [[ "$1" =~ $pattern ]] || return 2
  local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}" prerelease="${BASH_REMATCH[4]}"
  if [ "${#major}" -eq 1 ] && [[ "$major" < 3 ]]; then return 1; fi
  if [ "$major" = 3 ] && [ "$minor" = 0 ] && [ "$patch" = 0 ] && [ -n "$prerelease" ]; then return 1; fi
  return 0
}
check_installed_version() {
  local output installed pattern='^vk-ssl-auto-deploy-go[[:space:]]+([^[:space:]]+)[[:space:]]+\(built at .+\)$'
  output=$("$BIN_PATH" -version 2>/dev/null) || error "无法识别当前版本，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。"
  output="${output%$'\r'}"
  [[ "$output" =~ $pattern ]] || error "无法识别当前版本，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。"
  installed="${BASH_REMATCH[1]}"
  if auto_update_supported "$installed"; then return 0
  else
    local result=$?
    [ "$result" -ne 2 ] || error "无法识别当前版本，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。"
    error "当前版本为 ${installed}，低于 3.0.0，不支持自动升级。请备份配置和证书，手动卸载旧程序后重新安装。"
  fi
}

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"; value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"; value="${value//$'\r'/\\r}"; value="${value//$'\t'/\\t}"
  printf '%s' "$value"
}
write_state() {
  local phase="$1" percent="$2" downloaded="$3" total="$4" message="$5" temporary
  temporary=$(mktemp "$(dirname "$STATE_PATH")/.vk-ssl-state.XXXXXX")
  printf '{"taskId":"%s","phase":"%s","percent":%s,"bytesDownloaded":%s,"totalBytes":%s,"message":"%s","updatedAt":"%s","targetVersion":"%s"}\n' \
    "$(json_escape "$TASK_ID")" "$phase" "$percent" "$downloaded" "$total" "$(json_escape "$message")" "$(date -Iseconds)" "$(json_escape "${VERSION:-}")" > "$temporary"
  chmod 644 "$temporary"
  mv -f "$temporary" "$STATE_PATH"
}
TMP_BIN='' HEADERS='' DOWNLOAD_PID='' BACKUP_PATH='' REPLACED=false
SOURCE_FILE="${SERVICE_FILE}.d/vk-ssl-download.conf"
SOURCE_CHANGED=false SOURCE_BACKUP='' SOURCE_TEMP=''
PREVIOUS_ACTIVE=false SUCCESS=false PROGRESS_ACTIVE=false
TOTAL_BYTES=0 DOWNLOADED=0 LAST_BUCKET=-1 LAST_UNKNOWN=0
finish_progress() {
  if [ "$PROGRESS_ACTIVE" = true ]; then printf '\n' >&2; PROGRESS_ACTIVE=false; fi
}
health_check() {
  local attempt
  for attempt in $(seq 1 30); do
    if systemctl is-active --quiet "$SERVICE_NAME" &&
      "$BIN_PATH" cli --config "$CONFIG_PATH" --addr "$HEALTH_ADDR" --timeout 3s status --expect-version "$VERSION" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
cleanup() {
  local result=$? message="${FAILURE_MESSAGE:-安装或更新失败，旧程序未被替换}"
  trap - EXIT INT TERM
  set +e
  if [ -n "$DOWNLOAD_PID" ]; then kill "$DOWNLOAD_PID" 2>/dev/null; wait "$DOWNLOAD_PID" 2>/dev/null; fi
  finish_progress
  if [ "$SUCCESS" != true ]; then
    [ "$result" -ne 0 ] || result=1
    if [ "$SOURCE_CHANGED" = true ]; then
      if [ -n "$SOURCE_BACKUP" ]; then mv -f "$SOURCE_BACKUP" "$SOURCE_FILE" || warn "请手动恢复下载配置: $SOURCE_BACKUP"
      else rm -f -- "$SOURCE_FILE"; fi
      systemctl daemon-reload
    fi
    if [ "$REPLACED" = true ] && [ -n "$BACKUP_PATH" ]; then
      local rollback
      rollback=$(mktemp "${INSTALL_DIR}/.vk-ssl-rollback.XXXXXX")
      if cp -p "$BACKUP_PATH" "$rollback" && mv -f "$rollback" "$BIN_PATH"; then
        if [ "$PREVIOUS_ACTIVE" = true ]; then
          if systemctl restart "$SERVICE_NAME" && systemctl is-active --quiet "$SERVICE_NAME"; then message="更新失败，已恢复旧程序并重新启动旧服务"
          else message="更新失败，旧程序已恢复，但旧服务启动失败"; fi
        else
          systemctl stop "$SERVICE_NAME" 2>/dev/null
          message="更新失败，已恢复旧程序及停止状态"
        fi
      else message="更新失败，自动回滚失败，请使用备份恢复: $BACKUP_PATH"; fi
      [ -z "$rollback" ] || rm -f -- "$rollback"
    elif [ "$REPLACED" = true ]; then message="安装失败，服务未通过检查，请查看服务日志"; fi
    write_state error 0 "$DOWNLOADED" "$TOTAL_BYTES" "$message"
    printf '[ERROR] %s\n' "$message" >&2
  fi
  [ -z "$TMP_BIN" ] || rm -f -- "$TMP_BIN"
  [ -z "$SOURCE_TEMP" ] || rm -f -- "$SOURCE_TEMP"
  [ -z "$HEADERS" ] || rm -f -- "$HEADERS"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
write_state init 0 0 0 "初始化安装/更新任务"
if [ "$IS_UPGRADE" = true ]; then
  check_installed_version
  info "检测到已有安装，将执行升级流程"
elif [ "$UPDATE_ONLY" = true ]; then error "未检测到已安装程序，请先执行 install.sh"; fi
if command -v curl >/dev/null; then DOWNLOADER=curl
elif command -v wget >/dev/null; then DOWNLOADER=wget
else error "未找到 curl 或 wget，请先安装其中之一"; fi

fetch_metadata() {
  if [ "$DOWNLOADER" = curl ]; then curl -fsSL --connect-timeout 5 --max-time 20 "$1"
  else wget -q --timeout=20 --tries=1 -O - "$1"; fi
}
read_version() {
  local METADATA
  METADATA=$(fetch_metadata "$1") || return 1
  VERSION=$(printf '%s' "$METADATA" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 | tr -d '\r') || return 1
  auto_update_supported "$VERSION"
}
VERSION="${VK_SSL_TARGET_VERSION:-}"
if [ -z "$VERSION" ]; then
  url="${VK_SSL_PACKAGE_JSON_URL:-$DOWNLOAD_BASE/package.json}"
  if ! read_version "$url"; then
    alternate=$(alternate_base "$DOWNLOAD_BASE")
    if [ -n "${VK_SSL_PACKAGE_JSON_URL:-}" ] || [ -z "$alternate" ]; then error "无法获取有效的版本号: $url"; fi
    warn "获取版本失败，切换下载站: $alternate"
    DOWNLOAD_BASE="$alternate"
    read_version "$DOWNLOAD_BASE/package.json" || error "两个下载站均无法获取有效的版本号"
  fi
fi
if auto_update_supported "$VERSION"; then :
else
  result=$?
  [ "$result" -ne 2 ] || error "无法获取有效的版本号"
  error "目标版本低于 3.0.0，请等待 3.0.0 或以上版本发布后重新安装"
fi
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH_SUFFIX=amd64 ;;
  aarch64|arm64) ARCH_SUFFIX=arm64 ;;
  *) error "不支持的 CPU 架构: $ARCH（仅支持 amd64 / arm64）" ;;
esac
info "检测到 CPU 架构: $ARCH -> $ARCH_SUFFIX"

# Parse only the final GET response, not a redirect or a separate HEAD request.
get_total() {
  awk '
    { sub(/\r$/, ""); line=$0; sub(/^[ \t]+/, "", line) }
    line ~ /^HTTP\/[0-9.]+ [0-9]+/ { lengthValue=0; split(line,status," "); code=status[2] }
    tolower(line) ~ /^content-length:[ \t]*[0-9]+$/ {
      sub(/^[^:]*:[ \t]*/, "", line); lengthValue=line
    }
    END { if (code >= 200 && code < 300) print lengthValue+0; else print 0 }
  ' "$HEADERS"
}
file_size() { if [ -f "$1" ]; then wc -c < "$1" | tr -d '[:space:]'; else printf 0; fi; }
show_progress() {
  local percent="$1" done="${2:-false}" now message
  now=$(date +%s)
  if [ ! -t 2 ] && [ "$done" != true ]; then
    if [ "$TOTAL_BYTES" -gt 0 ]; then
      [ $((percent / 10)) -gt "$LAST_BUCKET" ] || return 0
    else
      [ $((now - LAST_UNKNOWN)) -ge 5 ] || return 0
    fi
  fi
  if [ "$TOTAL_BYTES" -gt 0 ]; then
    message=$(awk -v p="$percent" -v d="$DOWNLOADED" -v t="$TOTAL_BYTES" 'BEGIN {printf "[INFO] [下载] %3d%%  %.1f MiB / %.1f MiB",p,d/1048576,t/1048576}')
  elif [ "$done" = true ]; then
    message=$(awk -v d="$DOWNLOADED" 'BEGIN {printf "[INFO] [下载] 100%%  已下载 %.1f MiB",d/1048576}')
  else
    message=$(awk -v d="$DOWNLOADED" 'BEGIN {printf "[INFO] [下载] 大小未知，已下载 %.1f MiB",d/1048576}')
  fi
  if [ -t 2 ]; then printf '\r%-90s' "$message" >&2; PROGRESS_ACTIVE=true
  else printf '%s\n' "$message" >&2; fi
  LAST_BUCKET=$((percent / 10)); LAST_UNKNOWN="$now"
  [ "$done" != true ] || finish_progress
}

TMP_BIN=$(mktemp "${INSTALL_DIR}/.vk-ssl-download.XXXXXX")
HEADERS=$(mktemp "${INSTALL_DIR}/.vk-ssl-headers.XXXXXX")
download_binary() {
  local DOWNLOAD_URL="$1" download_ok BINARY_VERSION
  : > "$HEADERS"
  : > "$TMP_BIN"
  TOTAL_BYTES=0 DOWNLOADED=0 LAST_BUCKET=-1 LAST_UNKNOWN=0
  failure=''
  info "正在下载新版本 v${VERSION}: ${DOWNLOAD_URL}"
  write_state downloading 0 0 0 "开始下载 v${VERSION}"
  if [ "$DOWNLOADER" = curl ]; then
    curl -fsSL --connect-timeout 5 --speed-limit 1 --speed-time 30 --max-time 1800 --dump-header "$HEADERS" -o "$TMP_BIN" "$DOWNLOAD_URL" &
  else
    wget --server-response --timeout=30 --tries=1 -O "$TMP_BIN" "$DOWNLOAD_URL" 2>"$HEADERS" &
  fi
  DOWNLOAD_PID=$!
  while kill -0 "$DOWNLOAD_PID" 2>/dev/null; do
    TOTAL_BYTES=$(get_total)
    DOWNLOADED=$(file_size "$TMP_BIN")
    PERCENT=0
    if [ "$TOTAL_BYTES" -gt 0 ]; then
      PERCENT=$((DOWNLOADED * 100 / TOTAL_BYTES))
      [ "$PERCENT" -lt 100 ] || PERCENT=99
    fi
    write_state downloading "$PERCENT" "$DOWNLOADED" "$TOTAL_BYTES" "下载中"
    show_progress "$PERCENT"
    sleep 1
  done
  download_ok=true
  if ! wait "$DOWNLOAD_PID"; then download_ok=false; fi
  DOWNLOAD_PID=''
  finish_progress
  if [ "$download_ok" != true ]; then failure="下载失败，请检查网络或下载地址"; return; fi
  TOTAL_BYTES=$(get_total); DOWNLOADED=$(file_size "$TMP_BIN")
  if [ "$DOWNLOADED" -eq 0 ]; then failure="下载失败：文件为空"; return; fi
  if [ "$TOTAL_BYTES" -gt 0 ] && [ "$DOWNLOADED" -ne "$TOTAL_BYTES" ]; then failure="下载失败：文件长度不匹配"; return; fi
  show_progress 100 true
  write_state downloaded 100 "$DOWNLOADED" "$TOTAL_BYTES" "下载完成，正在检查程序"
  chmod +x "$TMP_BIN"
  if ! BINARY_VERSION=$("$TMP_BIN" -version); then failure="下载的程序无法运行"; return; fi
  case "$BINARY_VERSION" in
    "vk-ssl-auto-deploy-go ${VERSION} (built at "*) ;;
    *) failure="下载程序版本不符，预期 ${VERSION}，实际: $BINARY_VERSION" ;;
  esac
}
release_path="$VERSION/vk-ssl-auto-deploy-linux-$ARCH_SUFFIX"
download_binary "${VK_SSL_RELEASE_BASE:-$DOWNLOAD_BASE/releases}/$release_path"
if [ -n "$failure" ] && [ -z "${VK_SSL_RELEASE_BASE:-}" ]; then
  alternate=$(alternate_base "$DOWNLOAD_BASE")
  if [ -n "$alternate" ]; then
    warn "$failure，切换下载站: $alternate"
    DOWNLOAD_BASE="$alternate"
    download_binary "$DOWNLOAD_BASE/releases/$release_path"
  fi
fi
[ -z "$failure" ] || error "$failure"
info "下载完成，程序版本检查通过"
if [ "$IS_UPGRADE" = true ]; then
  systemctl is-active --quiet "$SERVICE_NAME" && PREVIOUS_ACTIVE=true
  BACKUP_PATH="${BIN_PATH}.bak.$(date +%Y%m%d%H%M%S).$$"
  cp -p "$BIN_PATH" "$BACKUP_PATH"
  info "已备份旧版本: $BACKUP_PATH"
fi
mv -f "$TMP_BIN" "$BIN_PATH"; TMP_BIN=''; REPLACED=true
info "已替换可执行文件: $BIN_PATH"

# Preserve existing custom port/config arguments in the unit.
if [ ! -f "$SERVICE_FILE" ]; then
  info "正在配置 systemd 服务..."
  mkdir -p "$(dirname "$SERVICE_FILE")"
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=VK SSL Auto Deploy Service
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BIN_PATH}
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
fi
# 用独立配置保留下载站，升级时不改动已有的服务参数。
if [ ! -f "$SOURCE_FILE" ] || ! grep -Fxq "Environment=\"VK_SSL_DOWNLOAD_BASE=$DOWNLOAD_BASE\"" "$SOURCE_FILE"; then
  mkdir -p "${SERVICE_FILE}.d"
  SOURCE_TEMP=$(mktemp "${SERVICE_FILE}.d/.download.XXXXXX")
  printf '[Service]\nEnvironment="VK_SSL_DOWNLOAD_BASE=%s"\n' "$DOWNLOAD_BASE" > "$SOURCE_TEMP"
  chmod 644 "$SOURCE_TEMP"
  if [ -f "$SOURCE_FILE" ]; then
    SOURCE_BACKUP=$(mktemp "${SERVICE_FILE}.d/.previous.XXXXXX")
    cp -p "$SOURCE_FILE" "$SOURCE_BACKUP"
  fi
  SOURCE_CHANGED=true
  mv -f "$SOURCE_TEMP" "$SOURCE_FILE"
  SOURCE_TEMP=''
fi
write_state restarting 100 "$DOWNLOADED" "$TOTAL_BYTES" "正在重启服务"
info "正在重启服务: ${SERVICE_NAME} ..."
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"
if ! health_check; then error "服务未通过接口检查"; fi
mkdir -p "$(dirname "$COMMAND_PATH")"
WRAPPER=$(mktemp "$(dirname "$COMMAND_PATH")/.vk-ssl-command.XXXXXX")
printf '#!/bin/sh\nexec "%s" cli "$@"\n' "$BIN_PATH" > "$WRAPPER"
chmod 755 "$WRAPPER"
mv -f "$WRAPPER" "$COMMAND_PATH"

write_state done 100 "$DOWNLOADED" "$TOTAL_BYTES" "更新完成，服务已启动成功"
SUCCESS=true
[ -z "$SOURCE_BACKUP" ] || rm -f -- "$SOURCE_BACKUP"
info "服务启动成功！"
info "正在自动检测并测试 Nginx，已有配置将保留..."
if ! "$BIN_PATH" cli --config "$CONFIG_PATH" --addr "$HEALTH_ADDR" --timeout 2m nginx setup --auto </dev/null; then
  warn "Nginx 自动配置未完成，不影响安装成功。可进入 vk-ssl → Nginx管理 → 设置 Nginx 目录手动设置。"
fi
printf '\n========================================\n' >&2
if [ "$IS_UPGRADE" = true ]; then info "升级完成！"; else info "安装完成！"; fi
printf '========================================\n\n' >&2
info "安装目录: $INSTALL_DIR"
info "可执行文件: $BIN_PATH"
info "服务名称: $SERVICE_NAME"
info "后台地址: ${HEALTH_ADDR}/admin"
printf '\n  常用命令:\n    终端管理:  vk-ssl\n    查看状态:  systemctl status %s\n    查看日志:  journalctl -u %s -f\n    重启服务:  systemctl restart %s\n    停止服务:  systemctl stop %s\n\n' "$SERVICE_NAME" "$SERVICE_NAME" "$SERVICE_NAME" "$SERVICE_NAME" >&2
printf '    卸载服务:  systemctl stop %s && systemctl disable %s && rm /etc/systemd/system/%s.service && systemctl daemon-reload\n\n' "$SERVICE_NAME" "$SERVICE_NAME" "$SERVICE_NAME" >&2

# curl | bash 的标准输入仍是脚本管道，菜单必须重新连接用户的控制终端。
# update.sh / 后台更新不打开菜单，无终端或重定向输出时也直接完成安装。
if [ "$UPDATE_ONLY" = false ] && [ "${VK_SSL_LOCK_HELD:-0}" != 1 ] && [ -t 1 ] && [ -t 2 ]; then
  if { exec 3<> /dev/tty; } 2>/dev/null; then
    info "正在进入 vk-ssl 终端管理..."
    [ -z "$HEADERS" ] || rm -f -- "$HEADERS"
    HEADERS=''
    # 安装已经成功；先释放锁并取消安装回滚陷阱，再交给终端管理进程。
    exec 9>&-
    trap - EXIT INT TERM
    exec "$BIN_PATH" cli --config "$CONFIG_PATH" --addr "$HEALTH_ADDR" <&3 >&3 2>&3 3>&-
  fi
fi
info "输入 vk-ssl 进入终端管理"
