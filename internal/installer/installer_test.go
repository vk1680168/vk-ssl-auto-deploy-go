package installer

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Commands are replaced inside a private PATH. These tests never invoke a real
// systemctl, download a release, or touch the host installation directories.
func bashPath(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	if runtime.GOOS == "windows" {
		if git, err := exec.LookPath("git"); err == nil {
			p := filepath.Join(filepath.Dir(git), "..", "bin", "bash.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	t.Skip("bash is required for installer transaction tests")
	return ""
}
func unixPath(path string) string {
	path = filepath.ToSlash(path)
	if len(path) > 2 && path[1] == ':' {
		return "/" + strings.ToLower(path[:1]) + path[2:]
	}
	return path
}
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

const mockCommand = `#!/usr/bin/env bash
set -eu
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >> "$VK_SSL_TEST_ROOT/commands.log"
case "$name" in
id) [ "${VK_SSL_INSTALL_DIR:-}" = "$VK_SSL_TEST_ROOT/install" ]; echo 0 ;;
uname) if [ "$1" = -s ]; then echo Linux; else echo x86_64; fi ;;
flock) [ ! -f "$VK_SSL_TEST_ROOT/lock-busy" ] ;;
sleep) exit 0 ;;
ss) if [ -f "$VK_SSL_TEST_ROOT/conflict" ]; then echo "LISTEN 0 128 0.0.0.0:6001"; fi ;;
curl)
    dest=""; url=""
    while [ "$#" -gt 0 ]; do
        case "$1" in -o) dest="$2"; shift 2 ;; *) url="$1"; shift ;; esac
    done
    case "$url" in
        *package.json) cp "$VK_SSL_TEST_ROOT/package.json" "$dest" ;;
        *install.sh) [ ! -f "$VK_SSL_TEST_ROOT/bootstrap-fail" ]; cp "$VK_SSL_TEST_INSTALL_SCRIPT" "$dest" ;;
        *) [ ! -f "$VK_SSL_TEST_ROOT/download-fail" ]; cp "$VK_SSL_TEST_ROOT/candidate" "$dest" ;;
    esac
    ;;
systemd-run)
    [ ! -f "$VK_SSL_TEST_ROOT/systemd-run-fail" ]
    [ "$1" = --unit=vk-ssl-auto-deploy-update ]
    # Emulate systemd 219: reject unsupported options such as --no-block.
    [ "$2" = bash ]
    shift
    touch "$VK_SSL_TEST_ROOT/worker-started"
    if [ -f "$VK_SSL_TEST_ROOT/dispatch-deferred" ]; then
        printf '%s\n' "$2" > "$VK_SSL_TEST_ROOT/worker-script"
        exit 0
    fi
    export VK_SSL_TEST_DETACHED=1
    # Dispatch success is independent of the worker's eventual exit status.
    set +e
    "$@"
    printf '%s\n' "$?" > "$VK_SSL_TEST_ROOT/worker-result"
    exit 0
    ;;
systemctl)
    case "$1" in
        show) echo 250 ;;
        is-active)
            if [ "${2:-}" = vk-ssl-auto-deploy-update ]; then
                if [ -f "$VK_SSL_TEST_ROOT/updater-active" ]; then echo active; else echo inactive; exit 3; fi
            else
                [ -f "$VK_SSL_TEST_ROOT/running" ]
            fi
            ;;
        stop)
            if grep -Eq '(^|/)vk-ssl-auto-deploy\.service(/|$)' "$VK_SSL_CGROUP_FILE" && [ "${VK_SSL_TEST_DETACHED:-}" != 1 ]; then
                echo "installer tried to stop its own service cgroup" >&2
                exit 99
            fi
            rm -f "$VK_SSL_TEST_ROOT/running"
            ;;
        start)
            if [ -f "$VK_SSL_TEST_ROOT/start-fail" ] && grep -q NEW_BINARY "$VK_SSL_INSTALL_DIR/vk-ssl-auto-deploy"; then exit 1; fi
            touch "$VK_SSL_TEST_ROOT/running"
            ;;
        enable) touch "$VK_SSL_TEST_ROOT/enabled" ;;
        disable) rm -f "$VK_SSL_TEST_ROOT/enabled" ;;
        daemon-reload) : ;;
        reset-failed) : ;;
        *) echo "unexpected systemctl $*" >&2; exit 1 ;;
    esac
    ;;
*) exit 1 ;;
esac
`

func TestInstallTransactions(t *testing.T) {
	bash := bashPath(t)
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{"install.sh", "update.sh"} {
		if out, err := exec.Command(bash, "-n", unixPath(filepath.Join(repo, script))).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", script, err, out)
		}
	}
	cases := []struct {
		name            string
		upgrade, active bool
		failure         string
		wrapper         bool
		cgroup          string
	}{
		{"fresh", false, false, "", false, ""},
		{"upgrade-running", true, true, "", false, ""},
		{"upgrade-stopped", true, false, "", false, ""},
		{"download-failure", true, true, "download-fail", false, ""},
		{"invalid-binary", true, true, "invalid-binary", false, ""},
		{"start-failure-rollback", true, true, "start-fail", false, ""},
		{"occupied-port", true, true, "conflict", false, ""},
		{"maintenance-locked", true, true, "lock-busy", false, ""},
		{"wrapper-upgrade", true, true, "", true, ""},
		{"wrapper-download-failure", true, true, "bootstrap-fail", true, ""},
		{"legacy-web-v2", true, true, "", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"legacy-web-v1", true, true, "", true, "1:name=systemd:/system.slice/vk-ssl-auto-deploy.service/child\n"},
		{"legacy-web-deferred", true, true, "", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"legacy-web-launch-failure", true, true, "systemd-run-fail", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"legacy-web-invalid-binary", true, true, "invalid-binary", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"legacy-web-rollback", true, true, "start-fail", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"legacy-web-busy", true, true, "updater-active", true, "0::/system.slice/vk-ssl-auto-deploy.service\n"},
		{"new-updater-no-redispatch", true, true, "", true, "0::/system.slice/vk-ssl-auto-deploy-update.service\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			install := filepath.Join(root, "install")
			unitDir := filepath.Join(root, "units")
			commandDir := filepath.Join(root, "commands")
			mocks := filepath.Join(root, "mocks")
			tempDir := filepath.Join(root, "tmp with spaces")
			for _, p := range []string{install, unitDir, commandDir, mocks, tempDir} {
				if err := os.MkdirAll(p, 0755); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, content string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(content), 0755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"systemctl", "systemd-run", "id", "uname", "flock", "ss", "sleep", "curl"} {
				write(filepath.Join(mocks, name), mockCommand)
			}
			cgroup := tc.cgroup
			if cgroup == "" {
				cgroup = "0::/user.slice/terminal.scope\n"
			}
			write(filepath.Join(root, "cgroup"), cgroup)
			if tc.name == "legacy-web-deferred" {
				write(filepath.Join(root, "dispatch-deferred"), "")
			}
			candidate := "#!/usr/bin/env bash\n# NEW_BINARY\nprintf '%s\\n' \"$*\" >> \"$VK_SSL_TEST_ROOT/binary-calls\"\ncase \"$1\" in -version) echo 'vk-ssl-auto-deploy-go 2.6.0 (built at test)' ;; -config) echo 7443 ;; menu) echo MENU ;; *) exit 1 ;; esac\n"
			if tc.failure == "invalid-binary" {
				candidate = "#!/usr/bin/env bash\nexit 1\n"
			}
			write(filepath.Join(root, "candidate"), candidate)
			write(filepath.Join(root, "package.json"), "{\"version\":\"2.6.0\"}\n")
			config := "{\"port\":7443,\"key\":\"keep-key\",\"password\":\"keep-password\"}\n"
			write(filepath.Join(install, "config.json"), config)
			write(filepath.Join(install, "certificate.key"), "keep certificate")
			bin := filepath.Join(install, "vk-ssl-auto-deploy")
			unit := filepath.Join(unitDir, "vk-ssl-auto-deploy.service")
			if tc.upgrade {
				write(bin, "OLD_BINARY\n")
				write(unit, "ORIGINAL_UNIT\n")
			}
			if tc.active {
				write(filepath.Join(root, "running"), "")
				write(filepath.Join(root, "enabled"), "")
			}
			if tc.failure != "" && tc.failure != "invalid-binary" {
				write(filepath.Join(root, tc.failure), "")
			}
			// Existing state must not be clobbered by a rejected concurrent installation.
			state := filepath.Join(root, "vk-ssl-auto-deploy-update.state.json")
			preserveState := tc.failure == "lock-busy" || tc.failure == "updater-active"
			if preserveState {
				write(state, "existing task")
			}
			name := "install.sh"
			suffix := ""
			if tc.wrapper {
				name = "update.sh"
			} else if tc.upgrade {
				suffix = " --update"
			}
			cmd := exec.Command(bash, "-c", "export PATH="+quote(unixPath(mocks))+":\"$PATH\"; exec bash "+quote(unixPath(filepath.Join(repo, name)))+suffix)
			cmd.Env = append(os.Environ(),
				"TMPDIR="+unixPath(tempDir), "VK_SSL_CGROUP_FILE="+unixPath(filepath.Join(root, "cgroup")),
				"VK_SSL_TEST_ROOT="+unixPath(root), "VK_SSL_INSTALL_DIR="+unixPath(install),
				"VK_SSL_UNIT_DIR="+unixPath(unitDir), "VK_SSL_COMMAND_DIR="+unixPath(commandDir),
				"VK_SSL_STATE_DIR="+unixPath(root), "VK_SSL_LOCK_PATH="+unixPath(filepath.Join(root, "lock")),
				"VK_SSL_TEST_INSTALL_SCRIPT="+unixPath(filepath.Join(repo, "install.sh")),
				"VK_SSL_PACKAGE_URL=https://fixture/package.json", "VK_SSL_RELEASE_BASE=https://fixture/releases",
				"VK_SSL_INSTALL_SCRIPT_URL=https://fixture/install.sh")
			out, err := cmd.CombinedOutput()
			_, workerErr := os.Stat(filepath.Join(root, "worker-started"))
			workerStarted := workerErr == nil
			if tc.failure == "" && err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			if tc.failure != "" && !workerStarted && err == nil {
				t.Fatalf("expected failure:\n%s", out)
			}
			if tc.name == "legacy-web-deferred" {
				// Start only after the original bootstrap has exited. Its EXIT trap
				// must leave the worker and installer intact for the new unit.
				workerPath, err := os.ReadFile(filepath.Join(root, "worker-script"))
				if err != nil {
					t.Fatal(err)
				}
				worker := exec.Command(bash, "-c", "export PATH="+quote(unixPath(mocks))+":\"$PATH\"; exec bash "+quote(strings.TrimSpace(string(workerPath))))
				// Only mock infrastructure is inherited. The worker must restore its
				// own installation settings, just as with a real systemd launch.
				worker.Env = append(os.Environ(), "VK_SSL_TEST_ROOT="+unixPath(root),
					"VK_SSL_TEST_DETACHED=1", "VK_SSL_CGROUP_FILE="+unixPath(filepath.Join(root, "cgroup")))
				if output, err := worker.CombinedOutput(); err != nil {
					t.Fatalf("deferred worker: %v\n%s", err, output)
				}
				write(filepath.Join(root, "worker-result"), "0\n")
			}
			data, _ := os.ReadFile(bin)
			if tc.failure == "" {
				if !strings.Contains(string(data), "NEW_BINARY") {
					t.Fatal("new binary missing")
				}
				launcher, err := os.ReadFile(filepath.Join(commandDir, "vk-ssl"))
				if err != nil || !strings.Contains(string(launcher), "menu -config") {
					t.Fatalf("launcher missing: %s %v", launcher, err)
				}
			} else if string(data) != "OLD_BINARY\n" {
				t.Fatalf("old binary lost: %s", data)
			}
			if tc.upgrade {
				data, _ = os.ReadFile(unit)
				if string(data) != "ORIGINAL_UNIT\n" {
					t.Fatalf("old unit changed: %s", data)
				}
			}
			data, _ = os.ReadFile(filepath.Join(install, "config.json"))
			if string(data) != config {
				t.Fatal("configuration changed")
			}
			data, _ = os.ReadFile(filepath.Join(install, "certificate.key"))
			if string(data) != "keep certificate" {
				t.Fatal("certificate changed")
			}
			_, activeErr := os.Stat(filepath.Join(root, "running"))
			wantActive := tc.active || (!tc.upgrade && tc.failure == "")
			if (activeErr == nil) != wantActive {
				t.Fatalf("running=%t want %t", activeErr == nil, wantActive)
			}
			data, _ = os.ReadFile(state)
			if preserveState {
				if string(data) != "existing task" {
					t.Fatal("concurrent state overwritten")
				}
			} else {
				var state struct{ Phase string }
				if err := json.Unmarshal(data, &state); err != nil {
					t.Fatalf("state: %s %v", data, err)
				}
				want := "done"
				if tc.failure != "" {
					want = "error"
				}
				if state.Phase != want {
					t.Fatalf("phase=%s want %s", state.Phase, want)
				}
			}
			calls, _ := os.ReadFile(filepath.Join(root, "commands.log"))
			wantDispatch := strings.Contains(tc.cgroup, "vk-ssl-auto-deploy.service") && tc.failure != "updater-active"
			if strings.Contains(string(calls), "systemd-run ") != wantDispatch {
				t.Fatalf("unexpected dispatch:\n%s", calls)
			}
			if workerStarted {
				result, err := os.ReadFile(filepath.Join(root, "worker-result"))
				if err != nil || (strings.TrimSpace(string(result)) == "0") != (tc.failure == "") {
					t.Fatalf("worker result: %s %v", result, err)
				}
			}
			leftovers, err := filepath.Glob(filepath.Join(tempDir, "vk-ssl-update*"))
			if err != nil || len(leftovers) != 0 {
				t.Fatalf("worker scripts not cleaned: %v %v", leftovers, err)
			}
			if strings.Contains(string(calls), "kill") || strings.Contains(string(calls), "disable other") {
				t.Fatal("unrelated process affected")
			}
			binaryCalls, _ := os.ReadFile(filepath.Join(root, "binary-calls"))
			if strings.Contains(string(binaryCalls), "menu") {
				t.Fatal("installer automatically opened menu")
			}
			if tc.failure == "" && !strings.Contains(string(out), "vk-ssl") {
				t.Fatal("no menu entry hint")
			}
		})
	}
}
