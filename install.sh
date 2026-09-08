#!/bin/bash
set -e

INSTALL_DIR="/vk-ssl"
SERVICE_NAME="vk-ssl-auto-deploy"
BIN_NAME="vk-ssl-auto-deploy"
PACKAGE_JSON_URL="https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/package.json"
VERSION="$(curl -fsSL "$PACKAGE_JSON_URL" 2>/dev/null | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 | tr -d '\r' | xargs || true)"
if [ -z "$VERSION" ]; then
    echo "[ERROR] 无法从 package.json 获取版本号，请检查网络或稍后重试: $PACKAGE_JSON_URL"
    exit 1
fi
BASE_URL="https://gitee.com/vk168/vk-ssl-auto-deploy-go/releases/download/${VERSION}"
PORT=16001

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

# ========== 释放端口 16001 ==========
get_port_pids() {
    local pids=""
    if command -v lsof &>/dev/null; then
        pids=$(lsof -t -i:"$PORT" 2>/dev/null || true)
    fi
    if [ -z "$pids" ]; then
        pids=$(ss -tlnp "sport = :$PORT" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' || true)
    fi
    echo "$pids"
}

port_is_free() {
    local pids
    pids=$(get_port_pids)
    [ -z "$pids" ]
}

stop_service_for_pid() {
    local pid="$1"
    local svc=""
    svc=$(systemctl status "$pid" 2>/dev/null | head -1 | sed -n 's/.*● \([^ ]*\).*/\1/p' || true)
    if [ -z "$svc" ]; then
        svc=$(sed -n 's|.*system\.slice/\([^;]*\.service\).*|\1|p' /proc/"$pid"/cgroup 2>/dev/null | head -1 || true)
    fi
    if [ -n "$svc" ]; then
        svc="${svc%.service}.service"
        if [ "$svc" != "${SERVICE_NAME}.service" ]; then
            warn "  -> 进程 PID=$pid 由 $svc 守护，正在停止该服务..."
            systemctl stop "$svc" 2>/dev/null || true
            systemctl disable "$svc" 2>/dev/null || true
            return 0
        fi
    fi
    return 1
}

kill_port() {
    if port_is_free; then
        info "端口 $PORT 未被占用"
        return
    fi

    warn "端口 $PORT 被占用，正在强制释放..."

    # 第一步：停止本服务（如果正在运行）
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl kill "${SERVICE_NAME}" 2>/dev/null || true
    sleep 1
    if port_is_free; then
        info "端口 $PORT 已释放（停止本服务后）"
        return
    fi

    # 第二步：识别并停止守护该进程的其他 systemd 服务
    local pids
    pids=$(get_port_pids)
    for pid in $pids; do
        stop_service_for_pid "$pid" || true
    done
    sleep 1
    if port_is_free; then
        info "端口 $PORT 已释放（停止守护服务后）"
        return
    fi

    # 第三步：循环 kill，最多重试 5 轮（处理守护进程反复拉起的情况）
    local attempt=0
    local max_attempts=5
    while [ $attempt -lt $max_attempts ]; do
        attempt=$((attempt + 1))
        pids=$(get_port_pids)
        if [ -z "$pids" ]; then
            info "端口 $PORT 已释放"
            return
        fi

        for pid in $pids; do
            local pname ppid_val
            pname=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")
            ppid_val=$(ps -p "$pid" -o ppid= 2>/dev/null | tr -d ' ' || echo "")
            warn "  -> [第${attempt}轮] 终止进程 PID=$pid ($pname)"

            stop_service_for_pid "$pid" 2>/dev/null || true

            if [ -n "$ppid_val" ] && [ "$ppid_val" -gt 1 ] 2>/dev/null; then
                local ppname
                ppname=$(ps -p "$ppid_val" -o comm= 2>/dev/null || echo "unknown")
                warn "  -> 终止父进程 PID=$ppid_val ($ppname)"
                kill -9 "$ppid_val" 2>/dev/null || true
            fi

            kill -15 "$pid" 2>/dev/null || true
            sleep 1
            kill -9 "$pid" 2>/dev/null || true
        done
        sleep 1
    done

    # 第四步：最终使用 fuser 兜底（兼容两种语法）
    if ! port_is_free; then
        if command -v fuser &>/dev/null; then
            warn "使用 fuser 强制释放端口 $PORT ..."
            fuser -k "$PORT/tcp" 2>/dev/null || fuser -k -n tcp "$PORT" 2>/dev/null || true
            sleep 1
        fi
    fi

    if port_is_free; then
        info "端口 $PORT 已释放"
    else
        warn "端口 $PORT 仍被占用，将继续安装（新服务启动时会再次尝试）"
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
