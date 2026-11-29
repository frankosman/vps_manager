package cli

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
)

// fakeBin кладёт в начало PATH заглушку программы.
func fakeBin(t *testing.T, name, script string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, name), "#!/bin/sh\n"+script+"\n", 0o755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

var normalizers = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`sha256:[0-9a-f]{64}`), "sha256:<hex>"},
	{regexp.MustCompile(`\d{8}T\d{6}\.\d{3}Z-[0-9a-f]{12}`), "<history-id>"},
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT[\d:.]+Z`), "<time>"},
}

// goldenNorm — golden для ответов, где ревизии и время зависят от случайного порта и часов.
func goldenNorm(t *testing.T, name, got string) {
	t.Helper()
	for _, n := range normalizers {
		got = n.re.ReplaceAllString(got, n.repl)
	}
	golden(t, name, got)
}

type applyEnv struct {
	root     string
	sysLog   string
	listener net.Listener
}

// newApplyEnv готовит корень с узлом, поддельными mihomo и systemctl и открытым SOCKS-портом.
func newApplyEnv(t *testing.T) *applyEnv {
	t.Helper()
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	n, err := node.Read(p.Node())
	if err != nil {
		t.Fatal(err)
	}
	n.SocksPort = ln.Addr().(*net.TCPAddr).Port
	if err := node.Save(p.Node(), n); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.MihomoBin(), "#!/bin/sh\nexit 0\n", 0o755)
	sysLog := filepath.Join(t.TempDir(), "systemctl.log")
	fakeBin(t, "systemctl", `echo "$@" >> `+sysLog+"\nexit 0")
	return &applyEnv{root: root, sysLog: sysLog, listener: ln}
}

func TestApplyCommand(t *testing.T) {
	e := newApplyEnv(t)
	code, out := run(t, e.root, "apply", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	goldenNorm(t, "apply", out)

	p := paths.Paths{Root: e.root}
	cfg, err := os.ReadFile(p.Mihomo())
	if err != nil || !strings.Contains(string(cfg), "# selfvpn-rules-revision: sha256:") {
		t.Fatalf("mihomo.yaml: %v\n%s", err, cfg)
	}
	log, _ := os.ReadFile(e.sysLog)
	if strings.TrimSpace(string(log)) != "restart selfvpn-mihomo.service" {
		t.Fatalf("systemctl: %q", log)
	}
	if fi, _ := os.Stat(p.Mihomo()); fi.Mode().Perm() != 0o640 {
		t.Fatalf("права mihomo.yaml %v", fi.Mode().Perm())
	}

	// после apply diff чист
	_, out = run(t, e.root, "diff", "--json")
	if !strings.Contains(out, `"pending": false`) {
		t.Fatalf("diff после apply: %s", out)
	}
}

func TestApplyNotInstalled(t *testing.T) {
	code, out := run(t, t.TempDir(), "apply", "--json")
	if code == 0 || decodeError(t, out)["code"] != "not_installed" {
		t.Fatalf("код %d: %s", code, out)
	}
	root := installedRoot(t) // нет mihomo
	code, out = run(t, root, "apply", "--json")
	if code == 0 || decodeError(t, out)["code"] != "not_installed" {
		t.Fatalf("без mihomo: код %d: %s", code, out)
	}
}

func TestApplyMihomoCheckFailed(t *testing.T) {
	e := newApplyEnv(t)
	p := paths.Paths{Root: e.root}
	writeFile(t, p.MihomoBin(), "#!/bin/sh\necho 'rule 3: unknown proxy' >&2\nexit 1\n", 0o755)
	code, out := run(t, e.root, "apply", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	golden(t, "error_mihomo_check_failed", out)
	if _, err := os.Stat(p.Mihomo()); err == nil {
		t.Fatal("конфиг записан, хотя проверка не прошла")
	}
	if _, err := os.Stat(e.sysLog); err == nil {
		t.Fatal("systemctl вызван, хотя проверка не прошла")
	}
}

func TestApplyReloadFailedRolledBack(t *testing.T) {
	e := newApplyEnv(t)
	if code, out := run(t, e.root, "apply", "--json"); code != 0 {
		t.Fatal(out)
	}
	good, _ := os.ReadFile(paths.Paths{Root: e.root}.Mihomo())

	// restart падает только пока в конфиге есть bad.example
	fakeBin(t, "systemctl", `echo "$@" >> `+e.sysLog+"\n! grep -q bad.example "+paths.Paths{Root: e.root}.Mihomo())
	rev := revisionOf(t, e.root)
	body := `{"default":"direct","rules":[{"match":"domain","value":"bad.example","outbound":"direct"}]}`
	if code, out := run(t, e.root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev, "--json"); code != 0 {
		t.Fatal(out)
	}
	code, out := run(t, e.root, "apply", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "reload_failed_rolled_back" {
		t.Fatalf("%v", e)
	}
	if now, _ := os.ReadFile(paths.Paths{Root: e.root}.Mihomo()); string(now) != string(good) {
		t.Fatal("конфиг не вернулся")
	}
}

func TestApplyPortNotListeningFails(t *testing.T) {
	e := newApplyEnv(t)
	e.listener.Close()
	code, out := run(t, e.root, "apply", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка: порт не слушается")
	}
	if c := decodeError(t, out)["code"]; c != "reload_failed_down" {
		t.Fatalf("код %v", c)
	}
}

func TestHistoryAndRollback(t *testing.T) {
	e := newApplyEnv(t)
	if code, out := run(t, e.root, "apply", "--json"); code != 0 {
		t.Fatal(out)
	}
	_, hist := run(t, e.root, "history", "--json")
	var h struct {
		Entries []struct {
			ID      string
			Applied bool
			Rules   int
		}
	}
	if err := json.Unmarshal([]byte(hist), &h); err != nil || len(h.Entries) != 1 || !h.Entries[0].Applied || h.Entries[0].Rules != 2 {
		t.Fatalf("%v: %s", err, hist)
	}
	firstID := h.Entries[0].ID
	goldenNorm(t, "history", hist)

	// новый набор правил — и apply
	rev := revisionOf(t, e.root)
	body := `{"default":"direct","rules":[]}`
	run(t, e.root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev, "--json")
	if code, out := run(t, e.root, "apply", "--json"); code != 0 {
		t.Fatal(out)
	}
	// разные секунды в ID: подождать нельзя, поэтому проверяем по ревизии
	_, hist = run(t, e.root, "history", "--json")
	if err := json.Unmarshal([]byte(hist), &h); err != nil || len(h.Entries) != 2 || !h.Entries[0].Applied || h.Entries[1].Applied {
		t.Fatalf("%v: %s", err, hist)
	}

	code, out := run(t, e.root, "rollback", firstID, "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	goldenNorm(t, "rollback", out)
	_, show := run(t, e.root, "rules", "show", "--json")
	if !strings.Contains(show, "203.0.113.0/24") {
		t.Fatalf("rollback не вернул правила:\n%s", show)
	}
}

func TestRollbackUnknownID(t *testing.T) {
	e := newApplyEnv(t)
	for _, id := range []string{"20260101T000000.000Z-aaaaaaaaaaaa", "../../etc/passwd"} {
		code, out := run(t, e.root, "rollback", id, "--json")
		if code == 0 || decodeError(t, out)["code"] != "validation" {
			t.Fatalf("%s: код %d: %s", id, code, out)
		}
	}
}

func TestRollbackRestoresRulesOnFailure(t *testing.T) {
	e := newApplyEnv(t)
	if code, out := run(t, e.root, "apply", "--json"); code != 0 {
		t.Fatal(out)
	}
	_, hist := run(t, e.root, "history", "--json")
	var h struct{ Entries []struct{ ID string } }
	_ = json.Unmarshal([]byte(hist), &h)

	rev := revisionOf(t, e.root)
	run(t, e.root, "rules", "replace", "--file", ruleFile(t, `{"default":"direct","rules":[]}`), "--if-revision", rev, "--json")
	before, _ := os.ReadFile(paths.Paths{Root: e.root}.Rules())

	writeFile(t, paths.Paths{Root: e.root}.MihomoBin(), "#!/bin/sh\nexit 1\n", 0o755)
	if code, _ := run(t, e.root, "rollback", h.Entries[0].ID, "--json"); code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	after, _ := os.ReadFile(paths.Paths{Root: e.root}.Rules())
	if string(before) != string(after) {
		t.Fatal("rules.yaml не восстановлен после неудачного rollback")
	}
}
