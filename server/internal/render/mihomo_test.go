package render

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

const testProxyURL = "http://u:p@proxy.example:8080"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

var proxyEnv = env(map[string]string{"PROXY_URL": testProxyURL})

func egressNode() *node.Node  { return node.FromLegacy(rules.RoleEgress, 0, "") }
func ingressNode() *node.Node { return node.FromLegacy(rules.RoleIngress, 0, "127.0.0.1:16154") }

func egressViaProxy() *rules.File {
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	f.Rules = []rules.Rule{{Match: rules.MatchDomainSuffix, Value: "example.com", Outbound: "proxy"}}
	return f
}

type parsed struct {
	RedirPort   int    `yaml:"redir-port"`
	TProxyPort  int    `yaml:"tproxy-port"`
	SocksPort   int    `yaml:"socks-port"`
	RoutingMark int    `yaml:"routing-mark"`
	BindAddress string `yaml:"bind-address"`
	AllowLAN    bool   `yaml:"allow-lan"`
	Controller  string `yaml:"external-controller"`
	Secret      string `yaml:"secret"`
	Sniffer     struct {
		Enable   bool `yaml:"enable"`
		Override bool `yaml:"override-destination"`
	} `yaml:"sniffer"`
	Proxies []map[string]any `yaml:"proxies"`
	Groups  []map[string]any `yaml:"proxy-groups"`
	Rules   []string         `yaml:"rules"`
}

func mustParse(t *testing.T, b []byte) parsed {
	t.Helper()
	var p parsed
	if err := yaml.Unmarshal(b, &p); err != nil {
		t.Fatalf("невалидный YAML: %v\n%s", err, b)
	}
	return p
}

func TestRenderEgress(t *testing.T) {
	out, err := Render(egressNode(), egressViaProxy(), Options{Getenv: proxyEnv})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, out)

	// весь трафик приходит через ssh -L в SOCKS5: прозрачных входов нет
	if p.SocksPort != node.DefaultSocksPort || p.RedirPort != 0 || p.TProxyPort != 0 || p.RoutingMark != 0 {
		t.Fatalf("socks=%d redir=%d tproxy=%d routing-mark=%d", p.SocksPort, p.RedirPort, p.TProxyPort, p.RoutingMark)
	}
	if p.BindAddress != "127.0.0.1" || p.AllowLAN {
		t.Fatalf("прокси не должен слушать наружу: bind=%s allow-lan=%v", p.BindAddress, p.AllowLAN)
	}
	if !p.Sniffer.Enable || !p.Sniffer.Override {
		t.Fatalf("sniffer должен быть включён с override-destination: %+v", p.Sniffer)
	}
	if len(p.Proxies) != 1 || p.Proxies[0]["type"] != "http" || p.Proxies[0]["name"] != "proxy" || p.Proxies[0]["server"] != "proxy.example" {
		t.Fatalf("proxies: %v", p.Proxies)
	}
	if p.Rules[0] != "DOMAIN-SUFFIX,example.com,proxy" {
		t.Fatalf("первое правило: %q", p.Rules[0])
	}
	if last := p.Rules[len(p.Rules)-1]; last != "MATCH,DIRECT" {
		t.Fatalf("последнее правило: %q", last)
	}
}

func TestRenderProxyTypeFromURLScheme(t *testing.T) {
	cases := []struct {
		url, typ string
		tls      bool
		port     int
	}{
		{"http://u:p@h.example:8080", "http", false, 8080},
		{"https://h.example:8443", "http", true, 8443},
		{"https://h.example", "http", true, 443},
		{"socks5://u:p@h.example:1081", "socks5", false, 1081},
		{"socks5h://h.example", "socks5", false, 1080},
	}
	for _, c := range cases {
		out, err := Render(egressNode(), egressViaProxy(), Options{Getenv: env(map[string]string{"PROXY_URL": c.url})})
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		pr := mustParse(t, out).Proxies[0]
		tls, _ := pr["tls"].(bool)
		if pr["type"] != c.typ || tls != c.tls || pr["port"] != c.port {
			t.Errorf("%s: получено %v", c.url, pr)
		}
	}
}

func TestRenderBadProxyURLDoesNotLeakPassword(t *testing.T) {
	for _, raw := range []string{"ftp://u:secretpw@h.example:21", "http://u:secretpw@h.example:99999", "http://u:secretpw@h.example:abc"} {
		_, err := Render(egressNode(), egressViaProxy(), Options{Getenv: env(map[string]string{"PROXY_URL": raw})})
		if err == nil {
			t.Fatalf("%s: ожидалась ошибка", raw)
		}
		if strings.Contains(err.Error(), "secretpw") {
			t.Fatalf("пароль в тексте ошибки: %v", err)
		}
	}
}

func TestRenderDomainMatch(t *testing.T) {
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	f.Rules = []rules.Rule{{Match: rules.MatchDomain, Value: "example.org", Outbound: rules.OutDirect}}
	out, err := Render(egressNode(), f, Options{Getenv: env(nil)})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, out)
	if p.Rules[0] != "DOMAIN,example.org,DIRECT" {
		t.Fatalf("правило: %q", p.Rules[0])
	}
	if len(p.Proxies) != 0 {
		t.Fatalf("выход proxy без PROXY_URL и без правил не должен рендериться: %v", p.Proxies)
	}
}

func TestRenderMissingProxyFails(t *testing.T) {
	_, err := Render(egressNode(), egressViaProxy(), Options{Getenv: env(nil)})
	if err == nil || !strings.Contains(err.Error(), "PROXY_URL") {
		t.Fatalf("ожидалась ошибка про PROXY_URL, got %v", err)
	}
}

func TestRenderIngress(t *testing.T) {
	f := rules.Seed(rules.RoleIngress, "egress")
	f.Rules = append(f.Rules, rules.Rule{Match: rules.MatchDomainSuffix, Value: "ru", Outbound: rules.OutDirect})
	out, err := Render(ingressNode(), f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, out)
	if p.SocksPort != node.DefaultSocksPort || p.RedirPort != 0 || p.BindAddress != "127.0.0.1" {
		t.Fatalf("ingress: socks=%d redir=%d bind=%s", p.SocksPort, p.RedirPort, p.BindAddress)
	}
	if len(p.Proxies) != 1 || p.Proxies[0]["type"] != "socks5" || p.Proxies[0]["port"] != 16154 {
		t.Fatalf("proxies: %v", p.Proxies)
	}
	if p.Rules[0] != "DOMAIN-SUFFIX,ru,DIRECT" || p.Rules[len(p.Rules)-1] != "MATCH,egress" {
		t.Fatalf("rules: %v", p.Rules)
	}
}

func TestRenderRoleMismatch(t *testing.T) {
	if _, err := Render(ingressNode(), rules.Seed(rules.RoleEgress, rules.OutDirect), Options{}); err == nil {
		t.Fatal("роли node.yaml и rules.yaml не совпадают")
	}
}

func TestRenderUnknownOutboundRejected(t *testing.T) {
	f := rules.Seed(rules.RoleIngress, "egress")
	f.Rules = []rules.Rule{{Match: rules.MatchDomain, Value: "example.org", Outbound: "ghost"}}
	if _, err := Render(ingressNode(), f, Options{}); err == nil {
		t.Fatal("выход, которого нет в node.yaml, должен отвергаться")
	}
}

func TestRenderIngressDotSuffixNormalized(t *testing.T) {
	f := rules.Seed(rules.RoleIngress, "egress")
	f.Rules = []rules.Rule{{Match: rules.MatchDomainSuffix, Value: ".ru", Outbound: rules.OutDirect}}
	out, err := Render(ingressNode(), f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := mustParse(t, out).Rules[0]; got != "DOMAIN-SUFFIX,ru,DIRECT" {
		t.Fatalf("правило: %q", got)
	}
}

func TestRenderRejectsCommaInjection(t *testing.T) {
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	f.Rules = []rules.Rule{{Match: rules.MatchDomainSuffix, Value: "evil.com,REJECT", Outbound: rules.OutDirect}}
	if _, err := Render(egressNode(), f, Options{}); err == nil {
		t.Fatal("значение с запятой не должно рендериться")
	}
}

func TestRenderCustomSocksPort(t *testing.T) {
	n := egressNode()
	n.SocksPort = 21080
	out, err := Render(n, rules.Seed(rules.RoleEgress, rules.OutDirect), Options{Getenv: env(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if p := mustParse(t, out); p.SocksPort != 21080 {
		t.Fatalf("socks-port=%d", p.SocksPort)
	}
}

func TestRenderCIDR(t *testing.T) {
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	f.Rules = []rules.Rule{
		{Match: rules.MatchIPCIDR, Value: "203.0.113.0/24", Outbound: "proxy"},
		{Match: rules.MatchIPCIDR, Value: "2001:db8::/32", Outbound: rules.OutDirect},
		{Match: rules.MatchIPCIDR, Value: "10.1.2.3/8", Outbound: rules.OutDirect},
	}
	out, err := Render(egressNode(), f, Options{Getenv: proxyEnv})
	if err != nil {
		t.Fatal(err)
	}
	got := mustParse(t, out).Rules
	want := []string{
		"IP-CIDR,203.0.113.0/24,proxy,no-resolve",
		"IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"MATCH,DIRECT",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func fallbackNode() *node.Node {
	n := node.New(rules.RoleIngress)
	n.Outbounds = []node.Outbound{
		{Name: "egress-1", Type: node.TypeSocks5, Address: "127.0.0.1:16154"},
		{Name: "egress-2", Type: node.TypeSocks5, Address: "127.0.0.1:16155"},
		{Name: "egress", Type: node.TypeFallback, Members: []string{"egress-1", "egress-2"}},
	}
	return n
}

func TestRenderFallbackGroup(t *testing.T) {
	f := rules.Seed(rules.RoleIngress, "egress")
	out, err := Render(fallbackNode(), f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, out)
	if len(p.Proxies) != 2 || len(p.Groups) != 1 {
		t.Fatalf("proxies=%v groups=%v", p.Proxies, p.Groups)
	}
	g := p.Groups[0]
	if g["name"] != "egress" || g["type"] != "fallback" || g["url"] != node.DefaultCheckURL || g["interval"] != node.DefaultInterval {
		t.Fatalf("группа: %v", g)
	}
	if p.Rules[len(p.Rules)-1] != "MATCH,egress" {
		t.Fatalf("rules: %v", p.Rules)
	}
}

func TestRenderGroupWithMissingMemberEnv(t *testing.T) {
	n := node.New(rules.RoleEgress)
	n.Outbounds = []node.Outbound{
		{Name: "a", Type: node.TypeHTTP, FromEnv: "A_URL"},
		{Name: "b", Type: node.TypeHTTP, Address: "b.example:8080"},
		{Name: "pool", Type: node.TypeFallback, Members: []string{"a", "b"}},
	}
	f := rules.Seed(rules.RoleEgress, rules.OutDirect)
	out, err := Render(n, f, Options{Getenv: env(nil)})
	if err != nil {
		t.Fatalf("неиспользуемая группа с недоступным участником не должна ломать рендер: %v", err)
	}
	if p := mustParse(t, out); len(p.Groups) != 0 || len(p.Proxies) != 1 {
		t.Fatalf("proxies=%v groups=%v", p.Proxies, p.Groups)
	}
	f.Default = "pool"
	if _, err := Render(n, f, Options{Getenv: env(nil)}); err == nil || !strings.Contains(err.Error(), "A_URL") {
		t.Fatalf("используемая группа с недоступным участником: ожидалась ошибка про A_URL, got %v", err)
	}
}

func TestRenderHTTPSAddressUsesTLS(t *testing.T) {
	n := node.New(rules.RoleEgress)
	n.Outbounds = []node.Outbound{{Name: "up", Type: node.TypeHTTPS, Address: "up.example:443"}}
	f := rules.Seed(rules.RoleEgress, "up")
	out, err := Render(n, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pr := mustParse(t, out).Proxies[0]
	if pr["type"] != "http" || pr["tls"] != true {
		t.Fatalf("proxy: %v", pr)
	}
}

func TestRenderExternalControllerNeedsSecret(t *testing.T) {
	f := rules.Seed(rules.RoleIngress, "egress")
	out, err := Render(fallbackNode(), f, Options{Getenv: env(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if p := mustParse(t, out); p.Controller != "" || p.Secret != "" {
		t.Fatalf("без MIHOMO_SECRET контроллер выключен: %q", p.Controller)
	}
	out, err = Render(fallbackNode(), f, Options{Getenv: env(map[string]string{"MIHOMO_SECRET": "s3cret"})})
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, out)
	if p.Controller != "127.0.0.1:9090" || p.Secret != "s3cret" {
		t.Fatalf("controller=%q secret=%q", p.Controller, p.Secret)
	}
}

func TestRenderRevisionComments(t *testing.T) {
	n, f := fallbackNode(), rules.Seed(rules.RoleIngress, "egress")
	out, err := Render(n, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	rr, nr := Revisions(out)
	wantR, _ := rules.Revision(f)
	wantN, _ := n.Revision()
	if rr != wantR || nr != wantN {
		t.Fatalf("revisions %q %q, want %q %q", rr, nr, wantR, wantN)
	}
}
