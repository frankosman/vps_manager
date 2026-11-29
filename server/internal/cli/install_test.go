package cli

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/paths"
)

type installEnv struct {
	root  string
	state string
	port  int
}

// newInstallEnv: пустой корень, заглушки systemctl/id/useradd/userdel и слушающий порт.
func newInstallEnv(t *testing.T) *installEnv {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	state := t.TempDir()
	fakeBin(t, "systemctl", fmt.Sprintf(`S=%s
echo "$@" >> $S/log
for a; do U=$a; done
case "$1" in
  is-enabled) if [ -f $S/enabled.$U ]; then echo enabled; exit 0; else echo disabled; exit 1; fi;;
  is-active) if [ -f $S/active.$U ]; then echo active; exit 0; else echo inactive; exit 3; fi;;
  enable) touch $S/enabled.$U $S/active.$U;;
  disable) rm -f $S/enabled.$U $S/active.$U;;
  restart) touch $S/active.$U;;
esac
exit 0`, state))
	fakeBin(t, "id", fmt.Sprintf(`[ -f %s/user.$2 ]`, state))
	fakeBin(t, "useradd", fmt.Sprintf(`for a; do U=$a; done; echo "$@" >> %s/useradd; touch %s/user.$U`, state, state))
	fakeBin(t, "usermod", fmt.Sprintf(`echo "$@" >> %s/usermod`, state))
	fakeBin(t, "userdel", fmt.Sprintf(`rm -f %s/user.$1`, state))
	fakeBin(t, "pkill", fmt.Sprintf(`echo "$@" >> %s/pkill`, state))
	fakeBin(t, "journalctl", `echo "fake journal"`)
	return &installEnv{root: t.TempDir(), state: state, port: ln.Addr().(*net.TCPAddr).Port}
}

func (e *installEnv) logLines(t *testing.T) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(e.state, "log"))
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// makeRelease собирает каталог релиза с заглушками rulesd и mihomo.
func makeRelease(t *testing.T, api int, mihomoVer string, checkOK bool) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "rulesd"),
		fmt.Sprintf("#!/bin/sh\necho '{\"api\":%d,\"rulesd\":\"0.3.0\",\"mihomo\":\"\",\"installed\":false,\"role\":\"\"}'\n", api), 0o755)
	check := "exit 0"
	if !checkOK {
		check = "echo 'bad config' >&2; exit 1"
	}
	writeFile(t, filepath.Join(dir, "mihomo"),
		fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n  -v) echo 'Mihomo Meta %s linux amd64'; exit 0;;\n  -t) %s;;\nesac\nexit 0\n", mihomoVer, check), 0o755)
	return dir
}

func countLines(lines []string, prefix string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestInstallIngress(t *testing.T) {
	e := newInstallEnv(t)
	rel := makeRelease(t, 1, "v1.19.2", true)
	code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", rel, "--socks-port", fmt.Sprint(e.port))
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "install_ingress", out)

	p := paths.Paths{Root: e.root}
	for _, f := range []string{p.Node(), p.Rules(), p.Env(), p.Mihomo(), p.MihomoBin(),
		filepath.Join(p.Systemd(), "selfvpn-mihomo.service"), filepath.Join(p.Systemd(), "selfvpn-link@.service")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("нет %s: %v", f, err)
		}
	}
	env, _ := os.ReadFile(p.Env())
	if !regexp.MustCompile(`(?m)^MIHOMO_SECRET=[0-9a-f]{64}$`).Match(env) {
		t.Errorf("env: %q", env)
	}
	if fi, _ := os.Stat(p.Env()); fi.Mode().Perm() != 0o640 {
		t.Errorf("права env %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(p.Etc()); fi.Mode().Perm() != 0o750 {
		t.Errorf("права etc %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(p.SSHDir()); fi.Mode().Perm() != 0o700 {
		t.Errorf("права .ssh %v", fi.Mode().Perm())
	}
	if tgt, _ := os.Readlink(p.BinLink()); tgt != filepath.Join(p.Current(), "rulesd") {
		t.Errorf("ссылка rulesd: %q", tgt)
	}
	ua, _ := os.ReadFile(filepath.Join(e.state, "useradd"))
	if !strings.Contains(string(ua), "--system") || !strings.Contains(string(ua), "/usr/sbin/nologin") {
		t.Errorf("useradd: %q", ua)
	}

	lines := e.logLines(t)
	want := []string{"daemon-reload", "restart selfvpn-mihomo.service", "enable --now selfvpn-mihomo.service"}
	for _, w := range want {
		found := false
		for _, l := range lines {
			found = found || l == w
		}
		if !found {
			t.Errorf("systemctl %q не вызывался: %v", w, lines)
		}
	}

	// установленный узел виден через version и doctor
	_, v := run(t, e.root, "version", "--json")
	if !strings.Contains(v, `"installed": true`) || !strings.Contains(v, `"role": "ingress"`) || !strings.Contains(v, "v1.19.2") {
		t.Errorf("version: %s", v)
	}
}

func TestInstallIsIdempotent(t *testing.T) {
	e := newInstallEnv(t)
	rel := makeRelease(t, 1, "v1.19.2", true)
	args := []string{"install", "--role", "ingress", "--release-dir", rel, "--socks-port", fmt.Sprint(e.port)}
	if code, out := run(t, e.root, args...); code != 0 {
		t.Fatal(out)
	}
	before := e.logLines(t)
	code, out := run(t, e.root, args...)
	if code != 0 {
		t.Fatal(out)
	}
	golden(t, "install_again", out)
	after := e.logLines(t)
	if countLines(after, "restart") != countLines(before, "restart") || countLines(after, "daemon-reload") != countLines(before, "daemon-reload") {
		t.Fatalf("повторная установка перезапустила службу:\nбыло %v\nстало %v", before, after)
	}
}

func TestInstallUpgradeSwitchesRelease(t *testing.T) {
	e := newInstallEnv(t)
	p := paths.Paths{Root: e.root}
	port := fmt.Sprint(e.port)
	if code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", port); code != 0 {
		t.Fatal(out)
	}
	first, _ := os.Readlink(p.Current())
	code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", makeRelease(t, 1, "v1.19.3", true))
	if code != 0 {
		t.Fatal(out)
	}
	second, _ := os.Readlink(p.Current())
	if first == second || !strings.HasSuffix(second, "0.3.0_v1.19.3") {
		t.Fatalf("current: %q -> %q", first, second)
	}
	if countLines(e.logLines(t), "restart") != 2 {
		t.Fatalf("ожидался перезапуск при обновлении: %v", e.logLines(t))
	}
	// узел и ключи не тронуты
	if _, err := os.Stat(p.Node()); err != nil {
		t.Fatal(err)
	}
}

func TestInstallFailedApplyRestoresPreviousRelease(t *testing.T) {
	e := newInstallEnv(t)
	p := paths.Paths{Root: e.root}
	port := fmt.Sprint(e.port)
	if code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", port); code != 0 {
		t.Fatal(out)
	}
	first, _ := os.Readlink(p.Current())
	code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", makeRelease(t, 1, "v1.19.3", false))
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if c := decodeError(t, out)["code"]; c != "mihomo_check_failed" {
		t.Fatalf("код %v", c)
	}
	if now, _ := os.Readlink(p.Current()); now != first {
		t.Fatalf("current не вернулся: %q, было %q", now, first)
	}
}

func TestInstallEgress(t *testing.T) {
	e := newInstallEnv(t)
	p := paths.Paths{Root: e.root}
	code, out := run(t, e.root, "install", "--role", "egress", "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", fmt.Sprint(e.port))
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(p.Systemd(), "selfvpn-link@.service")); err == nil {
		t.Error("на egress не нужен юнит ссылок")
	}
	if _, err := os.Stat(p.SSHDir()); err == nil {
		t.Error("на egress не нужен .ssh")
	}
	n, _ := os.ReadFile(p.Node())
	if !strings.Contains(string(n), "PROXY_URL") || !strings.Contains(string(n), "role: egress") {
		t.Errorf("node.yaml:\n%s", n)
	}
}

func TestInstallRejects(t *testing.T) {
	e := newInstallEnv(t)
	good := makeRelease(t, 1, "v1.19.2", true)
	port := fmt.Sprint(e.port)
	cases := []struct {
		name string
		args []string
		code string
	}{
		{"api", []string{"--role", "ingress", "--release-dir", makeRelease(t, 7, "v1.19.2", true)}, "api_mismatch"},
		{"пустой каталог", []string{"--role", "ingress", "--release-dir", t.TempDir()}, "validation"},
		{"нет каталога", []string{"--role", "ingress", "--release-dir", "/nonexistent"}, "validation"},
		{"роль", []string{"--role", "middle", "--release-dir", good}, "validation"},
	}
	for _, c := range cases {
		code, out := run(t, e.root, append([]string{"install"}, c.args...)...)
		if code == 0 || decodeError(t, out)["code"] != c.code {
			t.Errorf("%s: код %d: %s", c.name, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc")); err == nil {
		t.Error("отказ не должен ничего создавать")
	}
	// смена роли у установленного узла
	if code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", good, "--socks-port", port); code != 0 {
		t.Fatal(out)
	}
	code, out := run(t, e.root, "install", "--role", "egress", "--release-dir", good)
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Errorf("смена роли: код %d: %s", code, out)
	}
	// usage
	if code, _ := run(t, e.root, "install"); code != 2 {
		t.Errorf("без флагов код %d, ожидался 2", code)
	}
}

func TestInstallKeepsExistingEnvSecret(t *testing.T) {
	e := newInstallEnv(t)
	p := paths.Paths{Root: e.root}
	writeFile(t, p.Env(), "PROXY_URL=http://u:p@example.org:8080\nMIHOMO_SECRET=abc\n", 0o600)
	rel := makeRelease(t, 1, "v1.19.2", true)
	if code, out := run(t, e.root, "install", "--role", "egress", "--release-dir", rel, "--socks-port", fmt.Sprint(e.port)); code != 0 {
		t.Fatal(out)
	}
	env, _ := os.ReadFile(p.Env())
	if !strings.Contains(string(env), "MIHOMO_SECRET=abc\n") || strings.Count(string(env), "MIHOMO_SECRET") != 1 || !strings.Contains(string(env), "PROXY_URL=") {
		t.Fatalf("env изменён: %q", env)
	}
}

func TestUninstallAndPurge(t *testing.T) {
	e := newInstallEnv(t)
	p := paths.Paths{Root: e.root}
	rel := makeRelease(t, 1, "v1.19.2", true)
	if code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", rel, "--socks-port", fmt.Sprint(e.port)); code != 0 {
		t.Fatal(out)
	}
	writeFile(t, filepath.Join(p.Links(), "egress1.env"), "LINK_HOST=203.0.113.5\n", 0o640)
	writeFile(t, filepath.Join(e.state, "enabled.selfvpn-link@egress1.service"), "", 0o644)

	code, out := run(t, e.root, "uninstall")
	if code != 0 {
		t.Fatal(out)
	}
	golden(t, "uninstall", out)
	for _, f := range []string{p.Lib(), filepath.Join(p.Systemd(), "selfvpn-mihomo.service"), filepath.Join(p.Systemd(), "selfvpn-link@.service")} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("%s не удалён", f)
		}
	}
	if _, err := os.Lstat(p.BinLink()); err == nil {
		t.Error("ссылка rulesd осталась")
	}
	for _, f := range []string{p.Node(), p.Rules(), p.Env()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("без --purge должен остаться %s", f)
		}
	}
	lines := e.logLines(t)
	if countLines(lines, "disable --now selfvpn-mihomo.service") != 1 || countLines(lines, "disable --now selfvpn-link@egress1.service") != 1 {
		t.Errorf("systemctl: %v", lines)
	}

	// повторный запуск ничего не меняет
	code, out = run(t, e.root, "uninstall")
	if code != 0 || !strings.Contains(out, `"changed": false`) {
		t.Fatalf("повторный uninstall: %d %s", code, out)
	}

	code, out = run(t, e.root, "uninstall", "--purge")
	if code != 0 || !strings.Contains(out, `"purged": true`) {
		t.Fatal(out)
	}
	if _, err := os.Stat(p.Etc()); err == nil {
		t.Error("--purge не удалил /etc/selfvpn")
	}
}

func TestDoctorAfterInstall(t *testing.T) {
	e := newInstallEnv(t)
	rel := makeRelease(t, 1, "v1.19.2", true)
	if code, out := run(t, e.root, "install", "--role", "ingress", "--release-dir", rel, "--socks-port", fmt.Sprint(e.port)); code != 0 {
		t.Fatal(out)
	}
	_, out := run(t, e.root, "doctor")
	if !strings.Contains(out, `"ok": true`) || !strings.Contains(out, "служба selfvpn-mihomo.service") {
		t.Fatalf("doctor:\n%s", out)
	}
	os.Remove(filepath.Join(e.state, "active.selfvpn-mihomo.service"))
	_, out = run(t, e.root, "doctor")
	if !strings.Contains(out, `"ok": false`) {
		t.Fatalf("служба остановлена, а doctor ok:\n%s", out)
	}
}
