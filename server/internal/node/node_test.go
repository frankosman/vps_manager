package node

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/rules"
)

const ingressYAML = `role: ingress
socks_port: 1080
outbounds:
  - name: egress-1
    type: socks5
    address: 127.0.0.1:16154
  - name: egress-2
    type: socks5
    address: 127.0.0.1:16155
  - name: egress
    type: fallback
    members: [egress-1, egress-2]
    check_url: https://www.gstatic.com/generate_204
    interval: 30
`

func TestParseIngressWithFallback(t *testing.T) {
	n, err := Parse([]byte(ingressYAML))
	if err != nil {
		t.Fatal(err)
	}
	if n.ControllerPort != DefaultControllerPort {
		t.Fatalf("controller_port по умолчанию: %d", n.ControllerPort)
	}
	if got := strings.Join(n.Names(), ","); got != "direct,egress-1,egress-2,egress" {
		t.Fatalf("имена: %s", got)
	}
	if n.DefaultOutbound() != "egress" {
		t.Fatalf("default для ingress: %s", n.DefaultOutbound())
	}
}

func TestParseEgressFromEnv(t *testing.T) {
	n, err := Parse([]byte("role: egress\noutbounds:\n  - {name: proxy, type: http, from_env: PROXY_URL}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n.SocksPort != DefaultSocksPort || n.Outbounds[0].FromEnv != "PROXY_URL" {
		t.Fatalf("%+v", n)
	}
	if n.DefaultOutbound() != Direct {
		t.Fatalf("default для egress: %s", n.DefaultOutbound())
	}
}

func TestParseJSON(t *testing.T) {
	_, err := Parse([]byte(`{"role":"egress","socks_port":1080,"outbounds":[{"name":"p","type":"socks5","address":"h.example:1080"}]}`))
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := map[string]string{
		"role: boss\n":                      "роль",
		"role: egress\nsocks_port: 70000\n": "socks_port",
		"role: egress\nsocks_port: 9090\n":  "совпадать",
		"role: egress\nunknown: 1\n":        "unknown",
		"role: egress\noutbounds:\n - {name: direct, type: socks5, address: a.example:1}\n":                                                              "зарезервировано",
		"role: egress\noutbounds:\n - {name: 'a,b', type: socks5, address: a.example:1}\n":                                                               "недопустимо",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:1}\n - {name: a, type: socks5, address: b.example:1}\n":                 "повторяется",
		"role: egress\noutbounds:\n - {name: a, type: vmess, address: a.example:1}\n":                                                                    "тип",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: nope}\n":                                                                          "host:port",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:0}\n":                                                                   "порт",
		"role: egress\noutbounds:\n - {name: a, type: socks5}\n":                                                                                         "address или from_env",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:1, from_env: X}\n":                                                      "либо",
		"role: egress\noutbounds:\n - {name: a, type: http, from_env: lower}\n":                                                                          "from_env",
		"role: egress\noutbounds:\n - {name: g, type: fallback, members: [zz]}\n":                                                                        "не описан",
		"role: egress\noutbounds:\n - {name: g, type: fallback}\n":                                                                                       "нет members",
		"role: egress\noutbounds:\n - {name: g, type: fallback, members: [g]}\n":                                                                         "саму себя",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:1}\n - {name: g, type: fallback, members: [a], check_url: 'ftp://x'}\n": "check_url",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:1}\n - {name: g, type: fallback, members: [a], interval: 1}\n":          "interval",
		"role: egress\noutbounds:\n - {name: a, type: socks5, address: a.example:1, members: [a]}\n":                                                     "только для групп",
	}
	for src, want := range cases {
		_, err := Parse([]byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: ожидалась ошибка с %q, got %v", src, want, err)
		}
	}
}

func TestGroupCycleRejected(t *testing.T) {
	src := `role: ingress
outbounds:
  - {name: a, type: fallback, members: [b]}
  - {name: b, type: fallback, members: [a]}
`
	if _, err := Parse([]byte(src)); err == nil || !strings.Contains(err.Error(), "цикл") {
		t.Fatalf("ожидался цикл, got %v", err)
	}
}

func TestNestedGroupsAllowed(t *testing.T) {
	src := `role: ingress
outbounds:
  - {name: a, type: socks5, address: 127.0.0.1:1}
  - {name: b, type: socks5, address: 127.0.0.1:2}
  - {name: inner, type: url-test, members: [a, b]}
  - {name: outer, type: fallback, members: [inner, a]}
`
	if _, err := Parse([]byte(src)); err != nil {
		t.Fatal(err)
	}
}

func TestRevisionStableAndSensitive(t *testing.T) {
	a, _ := Parse([]byte(ingressYAML))
	b, _ := Parse([]byte(ingressYAML))
	ra, _ := a.Revision()
	rb, _ := b.Revision()
	if ra != rb || !strings.HasPrefix(ra, "sha256:") {
		t.Fatalf("ревизия нестабильна: %s %s", ra, rb)
	}
	b.SocksPort = 1081
	if rc, _ := b.Revision(); rc == ra {
		t.Fatal("ревизия не изменилась при изменении порта")
	}
}

func TestLoadOrCreateMigratesLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "node.yaml")
	n, err := LoadOrCreate(path, FromLegacy(rules.RoleIngress, 2080, "127.0.0.1:16154"))
	if err != nil {
		t.Fatal(err)
	}
	if n.SocksPort != 2080 || n.Find("egress") == nil {
		t.Fatalf("%+v", n)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("node.yaml не создан")
	}
	if _, err := LoadOrCreate(path, FromLegacy(rules.RoleEgress, 0, "")); err == nil {
		t.Fatal("роль не совпадает — ожидалась ошибка")
	}
	if _, err := Read(filepath.Join(t.TempDir(), "none.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ожидался ErrNotExist, got %v", err)
	}
}

func TestLegacyEgressProxyHasTypeHTTP(t *testing.T) {
	n := FromLegacy(rules.RoleEgress, 0, "")
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	if o := n.Outbounds[0]; o.Name != "proxy" || o.FromEnv != "PROXY_URL" {
		t.Fatalf("%+v", o)
	}
}
