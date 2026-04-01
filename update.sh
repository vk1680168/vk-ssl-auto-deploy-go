#!/bin/bash
set -e

INSTALL_DIR="/vk-ssl"
SERVICE_NAME="vk-ssl-auto-deploy"
BIN_NAME="vk-ssl-auto-deploy"
PACKAGE_JSON_URL="https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/package.json"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  error "请使用 root 用户运行此脚本，例如: sudo bash update.sh"
fi

VERSION="$(curl -fsSL "$PACKAGE_JSON_URL" 2>/dev/null | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 | tr -d '\r' | xargs || true)"
if [ -z "$VERSION" ]; then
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
  error "未检测到已安装的程序: $BIN_PATH。请先执行安装脚本 install.sh"
fi

TMP_BIN="/tmp/${BIN_NAME}.new.$(date +%s)"
BACKUP_PATH="${BIN_PATH}.bak.$(date +%Y%m%d%H%M%S)"

info "正在下载新版本 v${VERSION} ..."
if command -v curl &>/dev/null; then
  curl -fSL -o "$TMP_BIN" "$DOWNLOAD_URL"
elif command -v wget &>/dev/null; then
  wget -qO "$TMP_BIN" "$DOWNLOAD_URL"
else
  error "未找到 curl 或 wget，请先安装其中之一"
fi

if [ ! -s "$TMP_BIN" ]; then
  rm -f "$TMP_BIN" 2>/dev/null || true
  error "下载失败：文件为空"
fi

chmod +x "$TMP_BIN"

cp "$BIN_PATH" "$BACKUP_PATH"
info "已备份旧版本: $BACKUP_PATH"

mv -f "$TMP_BIN" "$BIN_PATH"
info "已替换可执行文件: $BIN_PATH"

info "正在重启服务: ${SERVICE_NAME} ..."
systemctl daemon-reload 2>/dev/null || true
systemctl restart "${SERVICE_NAME}"

sleep 2
if systemctl is-active --quiet "${SERVICE_NAME}"; then
  info "更新完成，服务已启动成功"
else
  warn "更新完成，但服务可能未正常启动，请查看日志: journalctl -u ${SERVICE_NAME} -f"
fi

