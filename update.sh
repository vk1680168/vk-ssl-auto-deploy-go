#!/bin/bash
set -Eeuo pipefail
# Keep the public update.sh entrypoint and reuse the installer's progress,
# validation, lock, replacement and rollback implementation.
DEFAULT_DOWNLOAD_BASE='https://gitee.vk168.top'
export VK_SSL_DOWNLOAD_BASE="${VK_SSL_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}"
# 只在两个官方站点之间切换，不将自建站请求转到其他域名。
alternate_base() {
  case "$1" in
    https://gitee.vk168.top) echo https://gitee.cdn.vk168.top ;;
    https://gitee.cdn.vk168.top) echo https://gitee.vk168.top ;;
  esac
}
STATE_PATH="${VK_SSL_STATE_PATH:-/tmp/vk-ssl-auto-deploy-update.state.json}"
LOCK_PATH="${VK_SSL_LOCK_PATH:-/run/lock/vk-ssl-auto-deploy-update.lock}"
BIN_PATH="${VK_SSL_INSTALL_DIR:-/vk-ssl}/vk-ssl-auto-deploy"
export VK_SSL_UPDATE_TASK_ID="${VK_SSL_UPDATE_TASK_ID:-$(date +%s)-$$}"
[[ "$VK_SSL_UPDATE_TASK_ID" =~ ^[a-zA-Z0-9_-]+$ ]] || { printf '[ERROR] 无效更新任务编号\n' >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { printf '[ERROR] 请使用 root 用户运行更新脚本\n' >&2; exit 1; }
mkdir -p "$(dirname "$LOCK_PATH")" "$(dirname "$STATE_PATH")"
if [ "${VK_SSL_LOCK_HELD:-0}" != 1 ]; then
  exec 9>"$LOCK_PATH"
  flock -n 9 || { printf '[ERROR] 其他安装或更新正在执行\n' >&2; exit 1; }
  export VK_SSL_LOCK_HELD=1
fi
bootstrap_state() {
  local temporary
  temporary=$(mktemp "$(dirname "$STATE_PATH")/.vk-ssl-state.XXXXXX")
  printf '{"taskId":"%s","phase":"%s","percent":0,"bytesDownloaded":0,"totalBytes":0,"message":"%s","updatedAt":"%s"}\n' \
    "$VK_SSL_UPDATE_TASK_ID" "$1" "$2" "$(date -Iseconds)" > "$temporary"
  chmod 644 "$temporary"
  mv -f "$temporary" "$STATE_PATH"
}
error() { bootstrap_state error "$*"; printf '[ERROR] %s\n' "$*" >&2; exit 1; }

# 两个入口都先离线拒绝无法识别的版本。旧版本迁移只由 install.sh 执行。
LEGACY_VERSION=''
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
    LEGACY_VERSION="$installed"
  fi
}
TMP_SCRIPT=''
cleanup() {
  local result=$?
  trap - EXIT INT TERM
  if [ "$result" -ne 0 ]; then
    if ! grep -q '"phase":"error"' "$STATE_PATH" 2>/dev/null; then bootstrap_state error "更新脚本下载或执行失败，请检查网络和更新日志"; fi
    printf '[ERROR] 更新失败，请检查更新状态和日志\n' >&2
  fi
  [ -z "$TMP_SCRIPT" ] || rm -f -- "$TMP_SCRIPT"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bootstrap_state starting "正在检查已安装版本"
if [ ! -e "$BIN_PATH" ] && [ ! -L "$BIN_PATH" ]; then error "未检测到已安装程序，请先执行 install.sh"; fi
check_installed_version
if [ -n "$LEGACY_VERSION" ]; then
  bootstrap_state starting "检测到旧版 $LEGACY_VERSION，正在获取迁移脚本"
else
  bootstrap_state starting "正在获取更新脚本"
fi
TMP_SCRIPT=$(mktemp)
fetch_installer() {
  if command -v curl >/dev/null; then
    curl -fsSL --connect-timeout 5 --max-time 20 "$1" -o "$TMP_SCRIPT" || return 1
  else
    wget -q --timeout=20 --tries=1 -O "$TMP_SCRIPT" "$1" || return 1
  fi
  [ "$(head -n 1 "$TMP_SCRIPT")" = '#!/bin/bash' ] && bash -n "$TMP_SCRIPT"
}
base="${VK_SSL_DOWNLOAD_BASE%/}"
if ! fetch_installer "${VK_SSL_INSTALL_SCRIPT_URL:-$base/install.sh}"; then
  alternate=$(alternate_base "$base")
  if [ -n "${VK_SSL_INSTALL_SCRIPT_URL:-}" ] || [ -z "$alternate" ]; then error "无法获取有效的安装脚本"; fi
  printf '[WARN] 获取安装脚本失败，切换下载站: %s\n' "$alternate" >&2
  fetch_installer "$alternate/install.sh" || error "两个下载站均无法获取有效的安装脚本"
  export VK_SSL_DOWNLOAD_BASE="$alternate"
fi
bash "$TMP_SCRIPT" --update-only
