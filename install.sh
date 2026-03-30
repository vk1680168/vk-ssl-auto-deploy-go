#!/bin/bash
set -e

INSTALL_DIR="/vk-ssl"
SERVICE_NAME="vk-ssl-auto-deploy"
BIN_NAME="vk-ssl-auto-deploy"
VERSION="2.0"
BASE_URL="https://gitee.com/vk1688/vk-ssl-auto-deploy-go/releases/download/${VERSION}"
PORT=6001

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
    error "请使用 root 用户运行此脚本，例如: sudo bash install.sh"
fi

# ========== 检测是否为升级 ==========
IS_UPGRADE=false
if [ -f "${INSTALL_DIR}/${BIN_NAME}" ]; then
    IS_UPGRADE=true
    info "检测到已有安装，将执行升级流程"
fi

# ========== 检测 CPU 架构 ==========
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)
        ARCH_SUFFIX="amd64"
        ;;
    aarch64|arm64)
        ARCH_SUFFIX="arm64"
        ;;
    *)
        error "不支持的 CPU 架构: $ARCH（仅支持 amd64 / arm64）"
        ;;
esac
info "检测到 CPU 架构: $ARCH -> $ARCH_SUFFIX"

DOWNLOAD_URL="${BASE_URL}/vk-ssl-auto-deploy-linux-${ARCH_SUFFIX}"

# ========== 升级：停止旧服务 ==========
if [ "$IS_UPGRADE" = true ]; then
    info "正在停止旧服务..."
    systemctl stop ${SERVICE_NAME} 2>/dev/null || true
    sleep 1
fi

# ========== 释放端口 6001 ==========
kill_port() {
    local pids
    pids=$(lsof -t -i:"$PORT" 2>/dev/null || ss -tlnp "sport = :$PORT" 2>/dev/null | grep -oP 'pid=\K[0-9]+' || true)
    if [ -n "$pids" ]; then
        warn "端口 $PORT 被以下进程占用，正在强制释放..."
        for pid in $pids; do
            local pname
            pname=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")
            warn "  -> 终止进程 PID=$pid ($pname)"
            kill -9 "$pid" 2>/dev/null || true
        done
        sleep 1
        if lsof -i:"$PORT" &>/dev/null || ss -tln "sport = :$PORT" 2>/dev/null | grep -q "$PORT"; then
            error "无法释放端口 $PORT，请手动处理"
        fi
        info "端口 $PORT 已释放"
    else
        info "端口 $PORT 未被占用"
    fi
}
kill_port

# ========== 下载 ==========
mkdir -p "$INSTALL_DIR"
BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"

if [ "$IS_UPGRADE" = true ]; then
    BACKUP_PATH="${BIN_PATH}.bak.$(date +%Y%m%d%H%M%S)"
    cp "$BIN_PATH" "$BACKUP_PATH"
    info "已备份旧版本: $BACKUP_PATH"
fi

info "正在下载 ${DOWNLOAD_URL} ..."
if command -v curl &>/dev/null; then
    curl -fSL -o "$BIN_PATH" "$DOWNLOAD_URL"
elif command -v wget &>/dev/null; then
    wget -qO "$BIN_PATH" "$DOWNLOAD_URL"
else
    error "未找到 curl 或 wget，请先安装其中之一"
fi

chmod +x "$BIN_PATH"
info "下载完成: $BIN_PATH"

# ========== 创建 / 更新 systemd 服务 ==========
info "正在配置 systemd 服务..."
cat > /etc/systemd/system/${SERVICE_NAME}.service <<EOF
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

systemctl daemon-reload
systemctl enable ${SERVICE_NAME}
systemctl restart ${SERVICE_NAME}

sleep 2
if systemctl is-active --quiet ${SERVICE_NAME}; then
    info "服务启动成功！"
else
    warn "服务可能未正常启动，请查看日志: journalctl -u ${SERVICE_NAME} -f"
fi

# ========== 完成提示 ==========
echo ""
if [ "$IS_UPGRADE" = true ]; then
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN} 升级完成！${NC}"
    echo -e "${GREEN}========================================${NC}"
else
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN} 安装完成！${NC}"
    echo -e "${GREEN}========================================${NC}"
fi
echo ""
echo "  安装目录:  $INSTALL_DIR"
echo "  可执行文件: $BIN_PATH"
echo "  服务名称:  $SERVICE_NAME"
echo "  服务端口:  $PORT"
echo ""
echo "  常用命令:"
echo "    查看状态:  systemctl status ${SERVICE_NAME}"
echo "    查看日志:  journalctl -u ${SERVICE_NAME} -f"
echo "    重启服务:  systemctl restart ${SERVICE_NAME}"
echo "    停止服务:  systemctl stop ${SERVICE_NAME}"
echo "    卸载服务:  systemctl stop ${SERVICE_NAME} && systemctl disable ${SERVICE_NAME} && rm /etc/systemd/system/${SERVICE_NAME}.service && systemctl daemon-reload"
echo ""
