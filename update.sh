#!/usr/bin/env bash
# Reuse the install transaction for validation, locking, rollback and CLI setup.
set -Eeuo pipefail
URL="${VK_SSL_INSTALL_SCRIPT_URL:-https://gitee.com/vk168/vk-ssl-auto-deploy-go/raw/master/install.sh}"
[ "$(id -u)" -eq 0 ] || { echo "[ERROR] 请使用 root 运行" >&2; exit 1; }
TASK_SCRIPT="$(mktemp "${TMPDIR:-/tmp}/vk-ssl-update.XXXXXX")"
TASK_RUNNER=""
HANDED_OFF=false
report_failure() {
    # Preserve an existing installer's detailed error, or a running task's state.
    (
        state_dir="${VK_SSL_STATE_DIR:-/tmp}"
        state="$state_dir/vk-ssl-auto-deploy-update.state.json"
        exec 9>"${VK_SSL_LOCK_PATH:-/run/lock/vk-ssl-auto-deploy-maintenance.lock}"
        flock -n 9 || exit 0
        mkdir -p "$state_dir"
        if ! grep -q '"phase":"error"' "$state" 2>/dev/null; then
            temp="$(mktemp "$state.XXXXXX")"
            printf '%s\n' '{"phase":"error","percent":0,"message":"升级脚本下载或执行失败，请查看终端输出或升级日志"}' > "$temp"
            mv -f -- "$temp" "$state"
        fi
    ) || true
}
finish() {
    local rc="$?"
    trap - EXIT
    if [ "$HANDED_OFF" = false ]; then
        rm -f -- "$TASK_SCRIPT"
        if [ -n "$TASK_RUNNER" ]; then rm -f -- "$TASK_RUNNER"; fi
        if [ "$rc" -ne 0 ]; then report_failure; fi
    fi
    exit "$rc"
}
trap finish EXIT
CGROUP_FILE="${VK_SSL_CGROUP_FILE:-/proc/$$/cgroup}"
[ -r "$CGROUP_FILE" ] || { echo "[ERROR] 无法读取服务控制组，已取消升级以保留原服务" >&2; exit 1; }
if command -v curl >/dev/null; then
    curl -fsSL --connect-timeout 10 --max-time 120 -o "$TASK_SCRIPT" "$URL"
elif command -v wget >/dev/null; then
    wget -q --timeout=60 -O "$TASK_SCRIPT" "$URL"
else
    echo "[ERROR] 请先安装 curl 或 wget" >&2; exit 1
fi
[ -s "$TASK_SCRIPT" ] || { echo "[ERROR] 安装脚本为空" >&2; exit 1; }
# Old servers launch this script using nohup, which keeps it in the main
# service's cgroup. Transfer the job before install.sh can stop that service.
# Terminal callers and the new Go updater already run outside that cgroup.
if grep -Eq '(^|/)vk-ssl-auto-deploy\.service(/|$)' "$CGROUP_FILE"; then
    command -v systemd-run >/dev/null || { echo "[ERROR] 旧版后台升级需要 systemd-run，原服务未修改" >&2; exit 1; }
    active="$(systemctl is-active vk-ssl-auto-deploy-update 2>/dev/null || true)"
    case "$active" in
        active|activating|deactivating)
            rm -f -- "$TASK_SCRIPT"
            trap - EXIT
            echo "[ERROR] 更新任务正在执行中" >&2
            exit 1
            ;;
    esac
    systemctl reset-failed vk-ssl-auto-deploy-update 2>/dev/null || true
    TASK_RUNNER="$(mktemp "${TMPDIR:-/tmp}/vk-ssl-update-runner.XXXXXX")"
    # A standalone worker owns cleanup and failure reporting after the original
    # service exits. Persist its inputs, since systemd does not inherit our env.
    {
        printf '#!/usr/bin/env bash\nset -Eeuo pipefail\n'
        printf 'TASK_SCRIPT=%q\nTASK_RUNNER=%q\nHANDED_OFF=false\n' "$TASK_SCRIPT" "$TASK_RUNNER"
        for setting in VK_SSL_INSTALL_DIR VK_SSL_UNIT_DIR VK_SSL_COMMAND_DIR VK_SSL_STATE_DIR VK_SSL_LOCK_PATH VK_SSL_PACKAGE_URL VK_SSL_RELEASE_BASE; do
            if [[ -v "$setting" ]]; then printf 'export %s=%q\n' "$setting" "${!setting}"; fi
        done
        declare -f report_failure finish
        printf 'trap finish EXIT\nbash "$TASK_SCRIPT" --update\n'
    } > "$TASK_RUNNER"
    # The worker may stop our cgroup before systemd-run returns. From this point
    # the parent must not delete the files or overwrite the worker's result.
    HANDED_OFF=true
    # A simple service returns after startup, without waiting for the update.
    # Avoid --no-block, which systemd 219 does not support.
    if ! systemd-run --unit=vk-ssl-auto-deploy-update bash "$TASK_RUNNER"; then
        active="$(systemctl is-active vk-ssl-auto-deploy-update 2>/dev/null || true)"
        case "$active" in
            active|activating|deactivating) ;;
            *) HANDED_OFF=false ;;
        esac
        echo "[ERROR] 独立升级服务启动失败，请查看 journalctl -u vk-ssl-auto-deploy-update" >&2
        exit 1
    fi
    echo "[INFO] 升级任务已提交，日志: journalctl -u vk-ssl-auto-deploy-update"
    exit 0
fi
bash "$TASK_SCRIPT" --update
