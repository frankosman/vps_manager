package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/paths"
)

func secretFile(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	writeFile(t, p, value, 0o600)
	return p
}

func TestSecretSetKeepsOtherLinesAndDeletesFile(t *testing.T) {
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	writeFile(t, p.Env(), "# comment\nMIHOMO_SECRET=abc\nPROXY_URL=http://old:1\n", 0o640)

	f := secretFile(t, "socks5://u:p%40ss@proxy.example:1080\n")
	code, out := run(t, root, "secret", "set", "--name", "PROXY_URL", "--file", f, "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	var res secretSetResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !res.Pending || res.Name != "PROXY_URL" {
		t.Fatalf("ответ: %+v", res)
	}
	if strings.Contains(out, "p%40ss") || strings.Contains(out, "proxy.example") {
		t.Fatalf("значение секрета попало в вывод: %s", out)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("файл со значением должен быть удалён после чтения")
	}
	got, _ := os.ReadFile(p.Env())
	want := "# comment\nMIHOMO_SECRET=abc\nPROXY_URL=socks5://u:p%40ss@proxy.example:1080\n"
	if string(got) != want {
		t.Fatalf("env:\n%s\nwant:\n%s", got, want)
	}
	if fi, _ := os.Stat(p.Env()); fi.Mode().Perm() != 0o640 {
		t.Fatalf("права env %v, want 0640", fi.Mode().Perm())
	}

	// Повтор с тем же значением ничего не меняет.
	code, out = run(t, root, "secret", "set", "--name", "PROXY_URL", "--file", secretFile(t, "socks5://u:p%40ss@proxy.example:1080"), "--json")
	if code != 0 || !strings.Contains(out, `"changed": false`) {
		t.Fatalf("повтор: код %d: %s", code, out)
	}
}

func TestSecretStatusNeverPrintsValues(t *testing.T) {
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	writeFile(t, p.Env(), "MIHOMO_SECRET=abc\nPROXY_URL=http://u:topsecret@h:1\n", 0o640)
	code, out := run(t, root, "secret", "status", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	if strings.Contains(out, "topsecret") || strings.Contains(out, "abc") {
		t.Fatalf("значения в выводе: %s", out)
	}
	if !strings.Contains(out, `"PROXY_URL": true`) {
		t.Fatalf("ожидалось PROXY_URL: true, получено %s", out)
	}
}

func TestSecretUnset(t *testing.T) {
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	writeFile(t, p.Env(), "MIHOMO_SECRET=abc\nPROXY_URL=http://h:1\nPROXY_URL=http://dup:2\n", 0o640)
	code, out := run(t, root, "secret", "unset", "--name", "PROXY_URL", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	got, _ := os.ReadFile(p.Env())
	if string(got) != "MIHOMO_SECRET=abc\n" {
		t.Fatalf("env после unset: %q", got)
	}
}

func TestSecretRejects(t *testing.T) {
	root := installedRoot(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--name", "MIHOMO_SECRET", "--file", secretFile(t, "x")}, "нельзя менять"},
		{[]string{"--name", "PROXY_URL", "--file", secretFile(t, "ftp://h:1")}, "не принят"},
		{[]string{"--name", "PROXY_URL", "--file", secretFile(t, "http://a b@h:1")}, "пробел"},
		{[]string{"--name", "PROXY_URL", "--file", secretFile(t, "  ")}, "пустое"},
	}
	for _, c := range cases {
		code, out := run(t, root, append([]string{"secret", "set"}, c.args...)...)
		if code == 0 {
			t.Errorf("%v: ожидалась ошибка, получено %s", c.args, out)
			continue
		}
		if e := decodeError(t, out); !strings.Contains(e["message"].(string), c.want) {
			t.Errorf("%v: сообщение %q, ожидалось содержащее %q", c.args, e["message"], c.want)
		}
	}
}

func TestSecretNotInstalled(t *testing.T) {
	code, out := run(t, t.TempDir(), "secret", "status", "--json")
	if code == 0 {
		t.Fatalf("ожидалась ошибка: %s", out)
	}
	if e := decodeError(t, out); e["code"] != "not_installed" {
		t.Fatalf("код ошибки %v", e["code"])
	}
}
