package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/paths"
)

var update = flag.Bool("update", false, "обновить golden-файлы")

// run запускает команду на временном корне; возвращает код выхода и stdout.
func run(t *testing.T, root string, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := Env{
		Version:       "0.3.0",
		Getenv:        func(string) string { return "" },
		Geteuid:       func() int { return 0 },
		PortWait:      300 * time.Millisecond,
		SkipPortCheck: true,
		Stdout:        &out,
		Stderr:        &errb,
	}
	code := Main(append([]string{"--root", root}, args...), env)
	return code, out.String()
}

// golden сверяет вывод с testdata/<name>.golden.json. Эти файлы — контракт для VPS Manager:
// он разбирает ответы rulesd по ним, поэтому правятся только вместе с APIVersion.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden.json")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("нет golden-файла (запустите go test ./internal/cli -update): %v", err)
	}
	if string(want) != got {
		t.Fatalf("вывод не совпал с %s\n--- ожидалось\n%s\n--- получено\n%s", path, want, got)
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func decodeError(t *testing.T, out string) map[string]any {
	t.Helper()
	var v struct {
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.Error == nil {
		t.Fatalf("ожидался {\"error\":...}, получено %q (%v)", out, err)
	}
	return v.Error
}

const sampleNode = `role: ingress
socks_port: 1080
outbounds:
  - name: egress
    type: socks5
    address: 127.0.0.1:16154
`

const sampleRules = `role: ingress
default: egress
rules:
  - match: domain_suffix
    value: example.com
    outbound: direct
  - match: ip_cidr
    value: 203.0.113.0/24
    outbound: egress
`

func installedRoot(t *testing.T) string {
	root := t.TempDir()
	p := paths.Paths{Root: root}
	if err := os.MkdirAll(p.Etc(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p.Etc(), 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.Node(), sampleNode, 0o640)
	writeFile(t, p.Rules(), sampleRules, 0o640)
	return root
}

func TestVersionNotInstalled(t *testing.T) {
	code, out := run(t, t.TempDir(), "version", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "version_not_installed", out)
}

func TestVersionInstalled(t *testing.T) {
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	if err := os.MkdirAll(filepath.Dir(p.MihomoBin()), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.MihomoBin(), "#!/bin/sh\necho 'Mihomo Meta v1.19.2 linux amd64 with go1.23'\n", 0o755)
	code, out := run(t, root, "version", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "version_installed", out)
}

func TestRulesShow(t *testing.T) {
	code, out := run(t, installedRoot(t), "rules", "show", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "rules_show", out)
}

func TestRulesShowNotInstalled(t *testing.T) {
	code, out := run(t, t.TempDir(), "rules", "show", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	golden(t, "error_not_installed", out)
}

func TestRulesShowInvalid(t *testing.T) {
	root := installedRoot(t)
	writeFile(t, paths.Paths{Root: root}.Rules(), "role: ingress\ndefault: nope\nrules: []\n", 0o640)
	code, out := run(t, root, "rules", "show", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "validation" {
		t.Fatalf("код ошибки %v", e["code"])
	}
}

func TestDoctor(t *testing.T) {
	code, out := run(t, installedRoot(t), "doctor", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "doctor", out)
}

func TestDoctorNotInstalled(t *testing.T) {
	_, out := run(t, t.TempDir(), "doctor", "--json")
	golden(t, "doctor_not_installed", out)
}

func TestUnknownCommand(t *testing.T) {
	code, out := run(t, t.TempDir(), "bogus", "--json")
	if code != exitUsage {
		t.Fatalf("код %d", code)
	}
	decodeError(t, out)
}
