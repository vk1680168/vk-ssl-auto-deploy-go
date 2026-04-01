#!/bin/bash
set -e

INSTALL_DIR="/vk-ssl"
SERVICE_NAME="vk-ssl-auto-deploy"
BIN_NAME="vk-ssl-auto-deploy"
PACKAGE_JSON_URL="https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/package.json"
STATE_PATH="/tmp/vk-ssl-auto-deploy-update.state.json"
LOG_PATH="/tmp/vk-ssl-auto-deploy-update.log"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

write_state() {
  local phase="$1"
  local percent="${2:-0}"
  local downloaded="${3:-0}"
  local total="${4:-0}"
  local message="${5:-}"
  local ts
  ts=$(date -Iseconds 2>/dev/null || date +"%Y-%m-%dT%H:%M:%S%z")
  printf '{"phase":"%s","percent":%s,"bytesDownloaded":%s,"totalBytes":%s,"message":"%s","updatedAt":"%s"}\n' \
    "$phase" "$percent" "$downloaded" "$total" "$(echo "$message" | sed 's/"/\\"/g')" "$ts" > "$STATE_PATH"
}

get_file_size() {
  local f="$1"
  if [ ! -f "$f" ]; then
    echo 0
    return
  fi
  local n=""
  n="$(stat -c%s "$f" 2>/dev/null || true)"
  case "$n" in
    ''|*[!0-9]*) n="$(stat -f%z "$f" 2>/dev/null || true)" ;;
  esac
  case "$n" in
    ''|*[!0-9]*) n="$(wc -c < "$f" 2>/dev/null | tr -d ' ' || true)" ;;
  esac
  case "$n" in
    ''|*[!0-9]*) n=0 ;;
  esac
  echo "$n"
}

if [ "$(id -u)" -ne 0 ]; then
  error "请使用 root 用户运行此脚本，例如: sudo bash update.sh"
fi

mkdir -p "$(dirname "$STATE_PATH")" 2>/dev/null || true
touch "$LOG_PATH" 2>/dev/null || true
write_state "init" 0 0 0 "初始化更新任务"

VERSION="$(curl -fsSL "$PACKAGE_JSON_URL" 2>/dev/null | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 | tr -d '\r' | xargs || true)"
if [ -z "$VERSION" ]; then
  write_state "error" 0 0 0 "无法从 package.json 获取版本号"
  error "无法从 package.json 获取版本号，请检查网络或稍后重试: $PACKAGE_JSON_URL"
fi

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH_SUFFIX="amd64" ;;
  aarch64|arm64) ARCH_SUFFIX="arm64" ;;
  *) error "不支持的 CPU 架构: $ARCH（仅支持 amd64 / arm64）" ;;
esac
info "检测到 CPU 架构: $ARCH -> $ARCH_SUFFIX"

BASE_URL="https://gitee.com/vk168/vk-ssl-auto-deploy-go/releases/download/${VERSION}"
DOWNLOAD_URL="${BASE_URL}/vk-ssl-auto-deploy-linux-${ARCH_SUFFIX}"

BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"
if [ ! -f "$BIN_PATH" ]; then
  write_state "error" 0 0 0 "未检测到已安装的程序"
  error "未检测到已安装的程序: $BIN_PATH。请先执行安装脚本 install.sh"
fi

TMP_BIN="/tmp/${BIN_NAME}.new.$(date +%s)"
BACKUP_PATH="${BIN_PATH}.bak.$(date +%Y%m%d%H%M%S)"

info "正在下载新版本 v${VERSION} ..." | tee -a "$LOG_PATH"
write_state "downloading" 0 0 0 "开始下载 v${VERSION}"

TOTAL_BYTES="$(curl -fsSLI "$DOWNLOAD_URL" 2>/dev/null | awk -F': ' 'tolower($1)=="content-length"{print $2}' | tr -d '\r' | tail -n 1 || true)"
case "$TOTAL_BYTES" in
  ''|*[!0-9]*) TOTAL_BYTES=0 ;;
esac

if command -v curl &>/dev/null; then
  set +e
  curl -fSL -o "$TMP_BIN" "$DOWNLOAD_URL" >>"$LOG_PATH" 2>&1 &
  CURL_PID=$!
  set -e
  while kill -0 "$CURL_PID" 2>/dev/null; do
    DOWNLOADED="$(get_file_size "$TMP_BIN")"
    PERCENT=0
    if [ "$TOTAL_BYTES" -gt 0 ] 2>/dev/null; then
      PERCENT=$((DOWNLOADED * 100 / TOTAL_BYTES))
      if [ "$PERCENT" -gt 99 ]; then PERCENT=99; fi
    fi
    write_state "downloading" "$PERCENT" "$DOWNLOADED" "$TOTAL_BYTES" "下载中"
    sleep 1
  done
  wait "$CURL_PID"
elif command -v wget &>/dev/null; then
  wget -qO "$TMP_BIN" "$DOWNLOAD_URL" >>"$LOG_PATH" 2>&1
else
  write_state "error" 0 0 0 "未找到 curl 或 wget"
  error "未找到 curl 或 wget，请先安装其中之一"
fi

if [ ! -s "$TMP_BIN" ]; then
  rm -f "$TMP_BIN" 2>/dev/null || true
  write_state "error" 0 0 "$TOTAL_BYTES" "下载失败：文件为空"
  error "下载失败：文件为空"
fi

chmod +x "$TMP_BIN"
FINAL_DOWNLOADED="$(get_file_size "$TMP_BIN")"
write_state "downloaded" 100 "$FINAL_DOWNLOADED" "$TOTAL_BYTES" "下载完成"

cp "$BIN_PATH" "$BACKUP_PATH"
info "已备份旧版本: $BACKUP_PATH" | tee -a "$LOG_PATH"

mv -f "$TMP_BIN" "$BIN_PATH"
info "已替换可执行文件: $BIN_PATH" | tee -a "$LOG_PATH"

write_state "restarting" 100 "$FINAL_DOWNLOADED" "$TOTAL_BYTES" "正在重启服务"
info "正在重启服务: ${SERVICE_NAME} ..." | tee -a "$LOG_PATH"
systemctl daemon-reload 2>/dev/null || true
systemctl restart "${SERVICE_NAME}"

sleep 2
if systemctl is-active --quiet "${SERVICE_NAME}"; then
  write_state "done" 100 "$FINAL_DOWNLOADED" "$TOTAL_BYTES" "更新完成"
  info "更新完成，服务已启动成功" | tee -a "$LOG_PATH"
else
  write_state "done" 100 "$FINAL_DOWNLOADED" "$TOTAL_BYTES" "更新完成，但服务可能未正常启动"
  warn "更新完成，但服务可能未正常启动，请查看日志: journalctl -u ${SERVICE_NAME} -f"
fi

