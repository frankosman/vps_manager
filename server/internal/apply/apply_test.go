package apply

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

func testNode() *node.Node {
	n := node.FromLegacy(rules.RoleEgress, 0, "")
	return n
}

func testEnv(k string) string {
	if k == "PROXY_URL" {
		return "http://u:p@proxy.example:8080"
	}
	return ""
}

func rulesWith(hosts ...string) *rules.File {
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	for _, h := range hosts {
		f.Rules = append(f.Rules, rules.Rule{Match: rules.MatchDomain, Value: h, Outbound: rules.OutDirect})
	}
	return f
}

func shReload(t *testing.T, script string) func() ([]byte, error) {
	return func() ([]byte, error) { return exec.Command("sh", "-c", script).CombinedOutput() }
}

func codeOf(err error) string {
	var e *apperr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func baseConfig(t *testing.T) (Config, string) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mihomo.yaml")
	return Config{OutPath: out, FileMode: 0o600, Getenv: testEnv, Reload: shReload(t, "true")}, dir
}

func TestApplyWritesConfigAndHistory(t *testing.T) {
	cfg, dir := baseConfig(t)
	cfg.HistoryDir = filepath.Join(dir, "history")
	cfg.Now = func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) }
	res, err := Apply(cfg, testNode(), rulesWith("a.example"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.OutPath)
	if err != nil || !strings.Contains(string(data), "MATCH,DIRECT") {
		t.Fatalf("конфиг: %v\n%s", err, data)
	}
	if fi, _ := os.Stat(cfg.OutPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("права %v", fi.Mode().Perm())
	}
	if !res.Changed || res.HistoryID != "20261129T120000.000Z-"+shortRev(res.Revision) {
		t.Fatalf("%+v", res)
	}
	// тот же набор повторно: запись истории не дублируется
	res2, err := Apply(cfg, testNode(), rulesWith("a.example"))
	if err != nil || res2.Changed || res2.HistoryID != res.HistoryID {
		t.Fatalf("%+v %v", res2, err)
	}
	if list, _ := ListHistory(cfg.HistoryDir); len(list) != 1 {
		t.Fatalf("записей %d, want 1", len(list))
	}
}

func fakeMihomo(t *testing.T, script string) string {
	p := filepath.Join(t.TempDir(), "mihomo")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyCheckFailureKeepsCurrentConfig(t *testing.T) {
	cfg, _ := baseConfig(t)
	if _, err := Apply(cfg, testNode(), rulesWith("a.example")); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(cfg.OutPath)

	cfg.CoreBin = fakeMihomo(t, `echo "bad config" >&2; exit 1`)
	reloads := 0
	cfg.Reload = func() ([]byte, error) { reloads++; return nil, nil }
	_, err := Apply(cfg, testNode(), rulesWith("b.example"))
	if codeOf(err) != apperr.MihomoCheckFailed || !strings.Contains(err.Error(), "bad config") {
		t.Fatalf("got %v", err)
	}
	if now, _ := os.ReadFile(cfg.OutPath); string(now) != string(good) {
		t.Fatal("конфиг изменился, хотя mihomo -t не прошёл")
	}
	if reloads != 0 {
		t.Fatal("reload при непрошедшей проверке")
	}
	entries, _ := os.ReadDir(filepath.Dir(cfg.OutPath))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mihomo-") {
			t.Fatalf("остался временный файл %s", e.Name())
		}
	}
}

func TestApplyPassesConfigToMihomoCheck(t *testing.T) {
	cfg, dir := baseConfig(t)
	argsFile := filepath.Join(dir, "args")
	cfg.CoreBin = fakeMihomo(t, `echo "$@" > `+argsFile)
	if _, err := Apply(cfg, testNode(), rulesWith("a.example")); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.HasPrefix(string(args), "-t -d ") || !strings.Contains(string(args), " -f ") {
		t.Fatalf("args: %s", args)
	}
}

func TestApplyValidationError(t *testing.T) {
	cfg, _ := baseConfig(t)
	f := rulesWith()
	f.Default = "ghost"
	if _, err := Apply(cfg, testNode(), f); codeOf(err) != apperr.Validation {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(cfg.OutPath); err == nil {
		t.Fatal("конфиг записан при ошибке рендера")
	}
}

// reload падает на новом конфиге и проходит на старом: старый должен
// вернуться на место И быть перезагружен.
func TestApplyRollbackReloadsPrevious(t *testing.T) {
	cfg, dir := baseConfig(t)
	log := filepath.Join(dir, "reload.log")
	cfg.Reload = shReload(t, "echo run >> "+log+"; ! grep -q bad.example "+cfg.OutPath)
	cfg.HistoryDir = filepath.Join(dir, "history")

	if _, err := Apply(cfg, testNode(), rulesWith("good.example")); err != nil {
		t.Fatalf("первый apply: %v", err)
	}
	good, _ := os.ReadFile(cfg.OutPath)

	_, err := Apply(cfg, testNode(), rulesWith("good.example", "bad.example"))
	if codeOf(err) != apperr.ReloadFailedRolledBack || !strings.Contains(err.Error(), "возвращён и перезагружен") {
		t.Fatalf("ожидался откат с повторным reload, got %v", err)
	}
	if now, _ := os.ReadFile(cfg.OutPath); string(now) != string(good) {
		t.Fatal("после отката конфиг не прежний")
	}
	runs, _ := os.ReadFile(log)
	if n := strings.Count(string(runs), "run"); n != 3 {
		t.Fatalf("reload вызван %d раз, want 3 (первый apply, упавший, откат)", n)
	}
	if fi, _ := os.Stat(cfg.OutPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("права после отката %v, want 0600", fi.Mode().Perm())
	}
	if list, _ := ListHistory(cfg.HistoryDir); len(list) != 1 {
		t.Fatalf("неудавшийся apply попал в историю: %d записей", len(list))
	}
}

func TestApplyBothReloadsFail(t *testing.T) {
	cfg, _ := baseConfig(t)
	if _, err := Apply(cfg, testNode(), rulesWith("a.example")); err != nil {
		t.Fatal(err)
	}
	cfg.Reload = shReload(t, "false")
	_, err := Apply(cfg, testNode(), rulesWith("b.example"))
	if codeOf(err) != apperr.ReloadFailedDown || !strings.Contains(err.Error(), "может быть остановлен") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(cfg.OutPath); err != nil {
		t.Fatal("прежний конфиг должен остаться на месте")
	}
}

func TestApplyFirstReloadFailsRemovesConfig(t *testing.T) {
	cfg, _ := baseConfig(t)
	cfg.Reload = shReload(t, "false")
	_, err := Apply(cfg, testNode(), rulesWith("a.example"))
	if codeOf(err) != apperr.ReloadFailedDown {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(cfg.OutPath); err == nil {
		t.Fatal("нового конфига не должно остаться, если прежнего не было")
	}
}

func TestApplyWaitsForSocksPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n := testNode()
	n.SocksPort = ln.Addr().(*net.TCPAddr).Port

	cfg, _ := baseConfig(t)
	cfg.WaitPort, cfg.PortTimeout = true, time.Second
	if _, err := Apply(cfg, n, rulesWith("a.example")); err != nil {
		t.Fatalf("порт слушается, apply должен пройти: %v", err)
	}

	ln.Close()
	cfg.PortTimeout = 300 * time.Millisecond
	_, err = Apply(cfg, n, rulesWith("b.example"))
	if codeOf(err) != apperr.ReloadFailedDown {
		t.Fatalf("порт не слушается: ожидалось reload_failed_down (и откат тоже не поднял порт), got %v", err)
	}
}

func TestApplyNoReloadWritesOnly(t *testing.T) {
	cfg, _ := baseConfig(t)
	cfg.Reload = nil
	if _, err := Apply(cfg, testNode(), rulesWith("a.example")); err != nil {
		t.Fatal(err)
	}
}
