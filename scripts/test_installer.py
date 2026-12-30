"""Installer integration tests: local HTTP fixture, isolated files, fake systemd.

Run: python scripts/test_installer.py --bash /path/to/bash
The wget case uses a curl-backed transport shim when wget is unavailable.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--bash", default=shutil.which("bash"))
args, remaining = parser.parse_known_args()
if not args.bash:
    parser.error("bash not found; pass --bash")
BASH = str(Path(args.bash).resolve())


def posix(path):
    value = str(path).replace("\\", "/")
    if os.name == "nt" and len(value) > 1 and value[1] == ":":
        return "/" + value[0].lower() + value[2:]
    return value


REAL_CURL = subprocess.check_output([BASH, "-lc", "command -v curl"], text=True).strip()


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vk-ssl-installer-test-")
        self.root = Path(self.tmp.name).resolve()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.mode = "normal"
        self.version = "9.9.9"
        self.requests = []
        self.binary = (b'#!/bin/bash\nif [ "$1" = "-version" ]; then echo "vk-ssl-auto-deploy-go 9.9.9 (built at test)"; exit 0; fi\n'
                       b'case " $* " in\n'
                       b'  *" nginx setup --auto "*)\n'
                       b'    printf "%s\\n" "$@" > "$VK_TEST_ROOT/nginx-setup.args"\n'
                       b'    [ -f "$VK_TEST_ROOT/health-checked" ] || exit 10\n'
                       b'    if IFS= read -r input; then exit 11; fi\n'
                       b'    [ "${VK_TEST_NGINX_FAIL:-0}" != 1 ]; exit $? ;;\n'
                       b'  *" status "*) ;;\n'
                       b'  *" cli "*)\n'
                       b'    printf "%s\\n" "$@" > "$VK_TEST_ROOT/menu.args"\n'
                       b'    [ -t 0 ] && [ -t 1 ] && [ -t 2 ] || exit 12\n'
                       b'    grep -q \'"phase":"done"\' "$VK_SSL_STATE_PATH" || exit 13\n'
                       b'    if { : >&9; } 2>/dev/null; then exit 14; fi\n'
                       b'    if compgen -G "$VK_SSL_INSTALL_DIR/.vk-ssl-headers.*" >/dev/null; then exit 15; fi\n'
                       b'    [ -f "$VK_TEST_ROOT/nginx-setup.args" ] || exit 16\n'
                       b'    touch "$VK_TEST_ROOT/menu-ready"\n'
                       b'    exit "${VK_TEST_MENU_EXIT:-0}" ;;\n'
                       b'esac\n'
                       b'[ "${VK_TEST_HEALTH_FAIL:-0}" != 1 ] || exit 1\n'
                       b'touch "$VK_TEST_ROOT/health-checked"\nexit 0\n' + b"# padding\n" * 40000)
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *unused):
                pass

            def do_GET(self):
                owner.requests.append(self.path)
                if self.path in ("/package.json", "/vk-ssl/package.json"):
                    data = json.dumps({"version": owner.version}).encode()
                elif self.path in ("/install.sh", "/vk-ssl/install.sh"):
                    data = (REPO / "install.sh").read_bytes()
                elif self.path.endswith("/vk-ssl-auto-deploy-linux-amd64"):
                    self.send_response(302)
                    self.send_header("Location", "/binary")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                elif self.path == "/binary":
                    data = owner.binary
                    if owner.mode == "404":
                        self.send_error(404)
                        return
                    if owner.mode == "wrong-version":
                        data = data.replace(b"9.9.9", b"8.8.8")
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                if owner.mode != "unknown" or self.path != "/binary":
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.path == "/binary":
                    if owner.mode == "truncated":
                        self.wfile.write(data[:100])
                        return
                    self.wfile.write(data[: len(data) // 2])
                    self.wfile.flush()
                    if owner.mode == "progress":
                        # Allow a full polling cycle even when Bash starts slowly.
                        deadline = time.monotonic() + 6
                        while time.monotonic() < deadline:
                            if 0 < owner.state()["percent"] < 100:
                                break
                            time.sleep(0.1)
                    else:
                        time.sleep(1.4)
                    self.wfile.write(data[len(data) // 2 :])
                else:
                    self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.env = dict(os.environ, VK_TEST_ROOT=posix(self.root),
                        VK_SSL_INSTALL_DIR=posix(self.root / "install"),
                        VK_SSL_BACKUP_DIR=posix(self.root / "backups"),
                        VK_SSL_SERVICE_FILE=posix(self.root / "service"),
                        VK_SSL_COMMAND_PATH=posix(self.root / "vk-ssl"),
                        VK_SSL_STATE_PATH=posix(self.root / "state.json"),
                        VK_SSL_LOCK_PATH=posix(self.root / "update.lock"),
                        VK_SSL_PACKAGE_JSON_URL=self.base + "/package.json",
                        VK_SSL_RELEASE_BASE=self.base,
                        VK_SSL_INSTALL_SCRIPT_URL=self.base + "/install.sh",
                        VK_SSL_UPDATE_TASK_ID="fixture-task", NO_COLOR="1")
        self.env.pop("VK_SSL_LOCK_HELD", None)
        self.env.pop("VK_SSL_TARGET_VERSION", None)
        self.env.pop("VK_SSL_DOWNLOAD_BASE", None)
        if os.name == "nt":
            self.write_tool("python3", f'exec "{posix(sys.executable)}" "$@"\n')
        self.write_tool("id", 'echo 0\n')
        self.write_tool("uname", 'if [ "$1" = "-s" ]; then echo Linux; else echo x86_64; fi\n')
        self.write_tool("flock", '[ "${VK_TEST_LOCK_BUSY:-0}" != 1 ]\n')
        self.write_tool("systemctl", r'''printf '%s\n' "$*" >> "$VK_TEST_ROOT/systemctl.log"
case "$1" in
  is-active) [ -f "$VK_TEST_ROOT/active" ] ;;
  start|restart) touch "$VK_TEST_ROOT/active" ;;
  stop) rm -f "$VK_TEST_ROOT/active" ;;
  *) exit 0 ;;
esac
''')
        self.write_tool("sleep", 'if [ "${VK_TEST_HEALTH_FAIL:-0}" = 1 ]; then /usr/bin/sleep 0.02; else /usr/bin/sleep "$@"; fi\n')
        self.env_file = self.root / "env.sh"
        self.env_file.write_text(f'export PATH="{posix(self.tools)}:$PATH"\n', encoding="utf-8")
        self.env["BASH_ENV"] = posix(self.env_file)

    def write_tool(self, name, text):
        path = self.tools / name
        path.write_text("#!/bin/bash\n" + text, encoding="utf-8", newline="")
        path.chmod(0o755)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        assert self.root == Path(self.tmp.name).resolve()
        assert self.root.name.startswith("vk-ssl-installer-test-")
        self.tmp.cleanup()

    def run_installer(self, update=False, piped=False, terminal=False):
        script = REPO / ("update.sh" if update else "install.sh")
        command = [BASH] if piped else [BASH, posix(script)]
        result = subprocess.run(command, input=script.read_bytes() if piped else None,
                                env=self.env, capture_output=not terminal, timeout=30)
        result.text = ((result.stdout or b"") + (result.stderr or b"")).decode("utf-8", errors="replace")
        return result

    def old_install(self, version="3.0.0"):
        path = self.root / "install" / "vk-ssl-auto-deploy"
        path.parent.mkdir(exist_ok=True)
        self.old_binary = (f'#!/bin/bash\nif [ "$1" = "-version" ]; then echo "vk-ssl-auto-deploy-go {version} (built at test)"; exit 0; fi\nexit 0\n').encode()
        path.write_bytes(self.old_binary)
        path.chmod(0o755)
        (self.root / "active").touch()
        (self.root / "service").write_text("custom unit with custom port", encoding="utf-8")
        return path

    def state(self):
        return json.loads((self.root / "state.json").read_text(encoding="utf-8"))

    def use_default_urls(self):
        for key in ("VK_SSL_INSTALL_SCRIPT_URL", "VK_SSL_PACKAGE_JSON_URL", "VK_SSL_RELEASE_BASE"):
            del self.env[key]

    def test_self_hosted_update(self):
        self.use_default_urls()
        self.env["VK_SSL_DOWNLOAD_BASE"] = self.base + "/vk-ssl/"
        self.old_install()
        result = self.run_installer(update=True, piped=True)
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual(self.requests, ["/vk-ssl/install.sh", "/vk-ssl/package.json",
                                        "/vk-ssl/releases/9.9.9/vk-ssl-auto-deploy-linux-amd64", "/binary"])
        source = self.root / "service.d" / "vk-ssl-download.conf"
        self.assertIn(f'Environment="VK_SSL_DOWNLOAD_BASE={self.base}/vk-ssl"', source.read_text())
        self.assertEqual((self.root / "service").read_text(), "custom unit with custom port")

    def route_official_urls(self, fail=""):
        self.old_install()
        self.use_default_urls()
        self.env["VK_TEST_FAIL"] = fail
        # Record the actual default URLs, routing all downloads to the local fixture.
        self.env["VK_TEST_SERVER"] = self.base
        self.env["VK_TEST_CURL"] = REAL_CURL
        self.write_tool("curl", r'''args=()
for arg in "$@"; do
  case "$arg" in
    http*)
      echo "$arg" >> "$VK_TEST_ROOT/urls"
      if [[ -n "$VK_TEST_FAIL" && "$arg" == *"$VK_TEST_FAIL"* ]]; then exit 35; fi
      arg="$VK_TEST_SERVER/${arg##*/}" ;;
  esac
  args+=("$arg")
done
exec "$VK_TEST_CURL" "${args[@]}"
''')

    def test_default_download_urls(self):
        self.route_official_urls()
        result = self.run_installer(update=True, piped=True)
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual((self.root / "urls").read_text().splitlines(), [
            "https://gitee.vk168.top/install.sh",
            "https://gitee.vk168.top/package.json",
            "https://gitee.vk168.top/releases/9.9.9/vk-ssl-auto-deploy-linux-amd64",
        ])

    def test_official_failover(self):
        main = "https://gitee.vk168.top"
        cdn = "https://gitee.cdn.vk168.top"
        release = "/releases/9.9.9/vk-ssl-auto-deploy-linux-amd64"
        self.route_official_urls()
        for start, failed, expected in [
            (main, main, [main+"/install.sh", cdn+"/install.sh", cdn+"/package.json", cdn+release]),
            (main, main+"/package.json", [main+"/package.json", cdn+"/package.json", cdn+release]),
            (cdn, cdn+"/releases", [cdn+"/package.json", cdn+release, main+release]),
        ]:
            with self.subTest(failed=failed):
                self.env["VK_SSL_DOWNLOAD_BASE"] = start + "/"
                self.env["VK_TEST_FAIL"] = failed
                urls = self.root / "urls"
                urls.write_text("")
                result = self.run_installer(update=failed == main, piped=True)
                self.assertEqual(result.returncode, 0, result.text)
                self.assertEqual(urls.read_text().splitlines(), expected)
                source = self.root / "service.d" / "vk-ssl-download.conf"
                self.assertIn("VK_SSL_DOWNLOAD_BASE=" + expected[-1].removesuffix(release), source.read_text())

    def test_both_sites_down_preserves_installation(self):
        self.route_official_urls("/releases/")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len((self.root / "urls").read_text().splitlines()), 3)
        self.assertEqual(self.state()["phase"], "error")
        self.assertEqual((self.root / "install" / "vk-ssl-auto-deploy").read_bytes(), self.old_binary)
        self.assertFalse((self.root / "systemctl.log").exists())

    def test_install_redirect_and_percentage(self):
        self.mode = "progress"
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.text)
        self.assertRegex(result.text, r"\b[1-9][0-9]?%")
        self.assertIn("100%", result.text)
        self.assertIn("输入 vk-ssl", result.text)
        self.assertNotIn("\x1b", result.text)
        self.assertEqual(self.state()["phase"], "done")
        self.assertEqual(self.state()["totalBytes"], len(self.binary))
        self.assertEqual(self.state()["taskId"], "fixture-task")
        self.assertIn('cli "$@"', (self.root / "vk-ssl").read_text())
        self.assertFalse((self.root / "menu.args").exists())

    @unittest.skipUnless(os.isatty(1) and os.isatty(2), "requires terminal stdout and stderr")
    def test_terminal_piped_install_opens_menu_with_custom_paths(self):
        config_path = posix(self.root / "config with spaces.json")
        health_addr = "http://127.0.0.1:19001"
        self.env["VK_SSL_CONFIG_PATH"] = config_path
        self.env["VK_SSL_HEALTH_ADDR"] = health_addr
        result = self.run_installer(piped=True, terminal=True)
        self.assertEqual(result.returncode, 0)
        self.assertTrue((self.root / "menu-ready").exists())
        self.assertEqual((self.root / "menu.args").read_text().splitlines(),
                         ["cli", "--config", config_path, "--addr", health_addr])
        self.assertEqual(self.state()["phase"], "done")

    @unittest.skipUnless(os.isatty(1) and os.isatty(2), "requires terminal stdout and stderr")
    def test_terminal_reinstall_opens_menu_and_keeps_success_on_menu_exit(self):
        old = self.old_install()
        self.env["VK_TEST_MENU_EXIT"] = "130"
        result = self.run_installer(piped=True, terminal=True)
        self.assertEqual(result.returncode, 130)
        self.assertTrue((self.root / "menu-ready").exists())
        self.assertEqual(self.state()["phase"], "done")
        self.assertEqual(old.read_bytes(), self.binary)
        self.assertNotIn("stop", (self.root / "systemctl.log").read_text())

    @unittest.skipUnless(os.isatty(1) and os.isatty(2), "requires terminal stdout and stderr")
    def test_terminal_update_does_not_open_another_menu(self):
        self.old_install()
        result = self.run_installer(update=True, piped=True, terminal=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.state()["phase"], "done")
        self.assertFalse((self.root / "menu.args").exists())

    def test_unknown_length(self):
        self.mode = "unknown"
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.text)
        self.assertIn("大小未知", result.text)
        self.assertIn("100%", result.text)
        self.assertEqual(self.state()["totalBytes"], 0)

    def test_piped_install_sets_up_nginx_after_health_with_custom_paths(self):
        config_path = posix(self.root / "config with spaces.json")
        health_addr = "http://127.0.0.1:19001"
        self.env["VK_SSL_CONFIG_PATH"] = config_path
        self.env["VK_SSL_HEALTH_ADDR"] = health_addr
        result = self.run_installer(piped=True)
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual(self.state()["phase"], "done")
        self.assertNotIn("Nginx 自动配置未完成", result.text)
        self.assertEqual((self.root / "nginx-setup.args").read_text().splitlines(),
                         ["cli", "--config", config_path, "--addr", health_addr,
                          "--timeout", "2m", "nginx", "setup", "--auto"])

    def test_nginx_setup_failure_does_not_roll_back_successful_install(self):
        old = self.old_install()
        self.env["VK_TEST_NGINX_FAIL"] = "1"
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual(self.state()["phase"], "done")
        self.assertIn("Nginx 自动配置未完成", result.text)
        self.assertEqual(old.read_bytes(), self.binary)
        self.assertTrue((self.root / "active").exists())
        self.assertNotIn("stop", (self.root / "systemctl.log").read_text())

    def test_upgrade_keeps_unit_and_downloads_before_restart(self):
        self.old_install()
        result = self.run_installer(update=True)
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual((self.root / "service").read_text(), "custom unit with custom port")
        self.assertLess(result.text.index("下载完成"), result.text.index("正在重启服务"))
        self.assertNotIn("stop", (self.root / "systemctl.log").read_text())
        self.assertTrue(list((self.root / "install").glob("*.bak.*")))

    def test_download_failures_preserve_old_binary(self):
        old = self.old_install()
        for mode in ("404", "truncated", "wrong-version"):
            with self.subTest(mode=mode):
                self.mode = mode
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, result.text)
                self.assertEqual(old.read_bytes(), self.old_binary)
                self.assertEqual(self.state()["phase"], "error")
                self.assertFalse(list(old.parent.glob(".vk-ssl-download.*")))
                self.assertFalse((self.root / "nginx-setup.args").exists())
                if mode != "wrong-version":
                    self.assertNotIn("100%", result.text)

    def test_health_failure_rolls_back(self):
        old = self.old_install()
        source = self.root / "service.d" / "vk-ssl-download.conf"
        source.parent.mkdir()
        source.write_text("previous source")
        self.env["VK_SSL_DOWNLOAD_BASE"] = self.base + "/vk-ssl"
        self.env["VK_TEST_HEALTH_FAIL"] = "1"
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.text)
        self.assertEqual(source.read_text(), "previous source")
        self.assertEqual(old.read_bytes(), self.old_binary)
        self.assertIn("已恢复旧程序", self.state()["message"])
        self.assertFalse((self.root / "vk-ssl").exists())
        self.assertFalse((self.root / "nginx-setup.args").exists())

    def test_lock_busy_does_not_touch_state(self):
        self.old_install("2.6.0")
        self.env["VK_TEST_LOCK_BUSY"] = "1"
        (self.root / "state.json").write_text('{"taskId":"existing"}')
        for update in (False, True):
            result = self.run_installer(update=update)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.state()["taskId"], "existing")

    def test_update_bootstrap_failure_has_error_state(self):
        self.old_install()
        self.env["VK_SSL_INSTALL_SCRIPT_URL"] = self.base + "/missing-installer"
        result = self.run_installer(update=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state()["phase"], "error")
        self.assertEqual(self.state()["taskId"], "fixture-task")

    def legacy_data(self, version="2.5.7"):
        old = self.old_install(version)
        config = old.parent / "config.json"
        config.write_text('{"password":"preserved","certSaveDir":"../my certificates"}')
        cert = self.root / "my certificates" / "example.key"
        cert.parent.mkdir(exist_ok=True)
        cert.write_bytes(b"fixture key")
        return old, config, cert

    def test_legacy_migration_both_entrypoints(self):
        for update, version in [(False, "2.5.7"), (True, "v2.9.9"), (True, "3.0.0-rc.1")]:
            with self.subTest(version=version):
                old, config, cert = self.legacy_data(version)
                original = config.read_bytes()
                result = self.run_installer(update=update, piped=True)
                self.assertEqual(result.returncode, 0, result.text)
                self.assertEqual(self.state()["phase"], "done")
                self.assertEqual(old.read_bytes(), self.binary)
                self.assertEqual(config.read_bytes(), original)
                self.assertEqual(cert.read_bytes(), b"fixture key")
                self.assertFalse((self.root / "nginx-setup.args").exists())
                backup, = [b for b in (self.root / "backups").iterdir()
                           if (b / "program").read_bytes() == self.old_binary]
                self.assertEqual((backup / "config.json").read_bytes(), original)
                self.assertEqual((backup / "certificates" / cert.name).read_bytes(), b"fixture key")
                self.assertEqual((backup / "service").read_bytes(), (self.root / "service").read_bytes())
                if os.name != "nt":
                    self.assertEqual(backup.stat().st_mode & 0o777, 0o700)

    def test_legacy_failure_restores_data_and_service(self):
        old, config, cert = self.legacy_data()
        original = config.read_bytes()
        source = self.root / "service.d" / "vk-ssl-download.conf"
        source.parent.mkdir()
        source.write_text("old download site")
        self.binary = self.binary.replace(b'  *" status "*) ;;', b'''  *" status "*)
    echo changed > "$VK_SSL_INSTALL_DIR/config.json"
    echo changed > "$VK_TEST_ROOT/my certificates/example.key" ;;''')
        self.env["VK_TEST_HEALTH_FAIL"] = "1"
        result = self.run_installer(update=True)
        self.assertNotEqual(result.returncode, 0, result.text)
        self.assertEqual(self.state()["phase"], "error")
        self.assertIn("已恢复旧程序", self.state()["message"])
        self.assertEqual(old.read_bytes(), self.old_binary)
        self.assertEqual(config.read_bytes(), original)
        self.assertEqual(cert.read_bytes(), b"fixture key")
        self.assertEqual(source.read_text(), "old download site")
        self.assertTrue((self.root / "active").exists())
        self.assertFalse((self.root / "vk-ssl").exists())

    def test_legacy_download_and_backup_failures_do_not_replace_binary(self):
        old, config, cert = self.legacy_data()
        self.mode = "truncated"
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.text)
        self.assertFalse((self.root / "systemctl.log").exists())
        self.mode = "normal"
        config.write_text("{broken")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.text)
        self.assertEqual(self.state()["phase"], "error")
        self.assertTrue((self.root / "active").exists())
        self.assertEqual(config.read_text(), "{broken")
        self.assertEqual(cert.read_bytes(), b"fixture key")
        self.assertEqual(old.read_bytes(), self.old_binary)

    def test_unknown_versions_block_both_entrypoints_without_download(self):
        config = self.root / "config.json"
        config.write_text('{"password":"preserved"}')
        cert = self.root / "certificate.pem"
        cert.write_text("preserved certificate")
        for version in ("dev", "3.0", "03.0.0"):
            old = self.old_install(version)
            for update in (False, True):
                with self.subTest(version=version, update=update):
                    result = self.run_installer(update=update)
                    self.assertNotEqual(result.returncode, 0, result.text)
                    self.assertEqual(old.read_bytes(), self.old_binary)
                    self.assertEqual(config.read_text(), '{"password":"preserved"}')
                    self.assertEqual(cert.read_text(), "preserved certificate")
                    self.assertTrue((self.root / "active").exists())
                    self.assertFalse((self.root / "systemctl.log").exists())
                    self.assertFalse(list(old.parent.glob("*.bak.*")))
                    self.assertEqual(self.requests, [])
                    state = self.state()
                    self.assertEqual(state["phase"], "error")
                    self.assertEqual(state["taskId"], "fixture-task")
                    self.assertIn("手动卸载旧程序后重新安装", state["message"])
                    self.assertIn(state["message"], result.text)

    def test_missing_install_and_unreadable_version_are_rejected(self):
        result = self.run_installer(update=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("未检测到已安装程序", self.state()["message"])
        old = self.old_install()
        for data in (b"not executable", b"#!/bin/bash\necho invalid-output\n"):
            old.write_bytes(data)
            for update in (False, True):
                result = self.run_installer(update=update)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("无法识别当前版本", self.state()["message"])
                self.assertEqual(old.read_bytes(), data)
        self.assertEqual(self.requests, [])

    def test_moving_legacy_binary_allows_fresh_install_with_existing_config(self):
        old = self.old_install("2.6.0")
        self.version = "3.0.0"
        self.binary = self.binary.replace(b"9.9.9", b"3.0.0")
        config = old.parent / "config.json"
        config.write_text('{"password":"preserved"}')
        old.rename(old.with_suffix(".legacy-backup"))
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.text)
        self.assertEqual(self.state()["phase"], "done")
        self.assertEqual(self.state()["targetVersion"], "3.0.0")
        self.assertEqual(config.read_text(), '{"password":"preserved"}')

    def test_supported_versions_reach_the_update_flow(self):
        for version in ("3.0.0", "v3.0.0", "3.0.0+build.1", "3.0.1-rc.1", "3.10.0", "10.0.0"):
            self.old_install(version)
            self.requests.clear()
            self.env["VK_SSL_INSTALL_SCRIPT_URL"] = self.base + "/missing-installer"
            result = self.run_installer(update=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.requests, ["/missing-installer"])
            self.requests.clear()
            self.env["VK_SSL_PACKAGE_JSON_URL"] = self.base + "/missing-package"
            result = self.run_installer()
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.requests, ["/missing-package"])

    def test_old_target_version_never_downloads_or_replaces_program(self):
        for installed in (False, True):
            if installed:
                old = self.old_install()
            for version in ("2.6.0", "v2.9.9", "3.0.0-rc.1", "garbage\"version"):
                self.version = version
                self.requests.clear()
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, result.text)
                self.assertEqual(self.state()["phase"], "error")
                self.assertEqual(self.requests, ["/package.json"])
                self.assertFalse((self.root / "systemctl.log").exists())
                if installed:
                    self.assertEqual(old.read_bytes(), self.old_binary)

    def test_wget_only_metadata_and_progress(self):
        with self.env_file.open("a", encoding="utf-8") as f:
            f.write('command() { if [ "$1" = "-v" ] && [ "${2:-}" = curl ]; then return 1; fi; builtin command "$@"; }\n')
        self.write_tool("wget", r'''output='-'; headers=false; target=''
while [ "$#" -gt 0 ]; do
 case "$1" in
  -O) output="$2"; shift ;;
  --server-response) headers=true ;;
  http*) target="$1" ;;
 esac
 shift
done
''' + f'if [ "$headers" = true ]; then "{REAL_CURL}" -fsSL --dump-header - -o "$output" "$target" >&2; else "{REAL_CURL}" -fsSL -o "$output" "$target"; fi\n')
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.text)
        self.assertIn("100%", result.text)
        self.assertEqual(self.state()["totalBytes"], len(self.binary))


if __name__ == "__main__":
    unittest.main(argv=[__file__] + remaining)
