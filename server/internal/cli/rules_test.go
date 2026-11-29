package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apply"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

func revisionOf(t *testing.T, root string) string {
	t.Helper()
	_, out := run(t, root, "rules", "show", "--json")
	var v struct{ Revision string }
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	return v.Revision
}

func ruleFile(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "rules.in.yaml")
	writeFile(t, p, content, 0o600)
	return p
}

const replacement = `{"default":"direct","rules":[{"match":"domain_suffix","value":"Example.NET.","outbound":"egress"}]}`

func TestRulesReplace(t *testing.T) {
	root := installedRoot(t)
	rev := revisionOf(t, root)
	code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, replacement), "--if-revision", rev, "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "rules_replace", out)

	_, show := run(t, root, "rules", "show", "--json")
	if !strings.Contains(show, `"example.net"`) || strings.Contains(show, "203.0.113.0/24") {
		t.Fatalf("правила не заменились (или не нормализованы):\n%s", show)
	}

	// те же правила ещё раз: ревизия уже другая -> конфликт
	code, out = run(t, root, "rules", "replace", "--file", ruleFile(t, replacement), "--if-revision", rev, "--json")
	if code == 0 {
		t.Fatal("ожидался revision_conflict")
	}
	if e := decodeError(t, out); e["code"] != "revision_conflict" {
		t.Fatalf("%v", e)
	}
}

func TestRulesReplaceUnchanged(t *testing.T) {
	root := installedRoot(t)
	rev := revisionOf(t, root)
	_, show := run(t, root, "rules", "show", "--json")
	var v struct {
		Default string
		Rules   []rules.Rule
	}
	_ = json.Unmarshal([]byte(show), &v)
	body, _ := json.Marshal(map[string]any{"default": v.Default, "rules": v.Rules})
	code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, string(body)), "--if-revision", rev, "--json")
	if code != 0 || !strings.Contains(out, `"changed": false`) {
		t.Fatalf("код %d: %s", code, out)
	}
}

func TestRulesReplaceValidation(t *testing.T) {
	root := installedRoot(t)
	rev := revisionOf(t, root)
	before, _ := os.ReadFile(paths.Paths{Root: root}.Rules())
	for _, body := range []string{
		`{"default":"nowhere","rules":[]}`,
		`{"default":"direct","rules":[{"match":"domain","value":"bad host","outbound":"direct"}]}`,
		`{"default":"direct","rules":[{"match":"domain","value":"a.example","outbound":"ghost"}]}`,
		`{"default":"direct","rules":[],"extra":1}`,
		`{"role":"egress","default":"direct","rules":[]}`,
	} {
		code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev, "--json")
		if code == 0 {
			t.Fatalf("%s: ожидалась ошибка", body)
		}
		if e := decodeError(t, out); e["code"] != "validation" {
			t.Fatalf("%s: %v", body, e)
		}
	}
	after, _ := os.ReadFile(paths.Paths{Root: root}.Rules())
	if string(before) != string(after) {
		t.Fatal("rules.yaml изменился при ошибке проверки")
	}
}

func TestRulesReplaceNeedsRevisionOrForce(t *testing.T) {
	root := installedRoot(t)
	code, _ := run(t, root, "rules", "replace", "--file", ruleFile(t, replacement), "--json")
	if code != exitUsage {
		t.Fatalf("без --if-revision ожидался usage, код %d", code)
	}
	code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, replacement), "--force", "--json")
	if code != 0 {
		t.Fatalf("--force: код %d: %s", code, out)
	}
}

func TestRoute(t *testing.T) {
	root := installedRoot(t) // example.com -> direct, 203.0.113.0/24 -> egress, default egress
	cases := []struct {
		target, out, kind string
		idx               int
	}{
		{"example.com", "direct", "domain", 0},
		{"www.example.com:443", "direct", "domain", 0},
		{"WWW.Example.COM.", "direct", "domain", 0},
		{"notexample.com", "egress", "domain", -1},
		{"203.0.113.7", "egress", "ip", 1},
		{"203.0.113.7:8080", "egress", "ip", 1},
		{"198.51.100.1", "egress", "ip", -1},
		{"[2001:db8::1]:443", "egress", "ip", -1},
	}
	for _, c := range cases {
		code, out := run(t, root, "route", c.target, "--json")
		if code != 0 {
			t.Fatalf("%s: код %d: %s", c.target, code, out)
		}
		var r struct {
			Kind, Outbound, Resolved string
			Match                    *struct{ Index int }
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		gotIdx := -1
		if r.Match != nil {
			gotIdx = r.Match.Index
		}
		if r.Kind != c.kind || r.Outbound != c.out || gotIdx != c.idx || r.Resolved != c.out {
			t.Errorf("%s: %s", c.target, out)
		}
	}
	code, out := run(t, root, "route", "203.0.113.7", "--json")
	if code != 0 {
		t.Fatal(out)
	}
	golden(t, "route_ip", out)
}

// CIDR-правило не срабатывает на домен: правила ip_cidr рендерятся с no-resolve.
func TestRouteDomainSkipsCIDR(t *testing.T) {
	root := installedRoot(t)
	_, out := run(t, root, "route", "host.example.org", "--json")
	if !strings.Contains(out, `"match": null`) {
		t.Fatalf("домен не должен попадать в ip_cidr:\n%s", out)
	}
}

func TestRouteBadTarget(t *testing.T) {
	code, out := run(t, installedRoot(t), "route", "bad host", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "validation" {
		t.Fatalf("%v", e)
	}
}

func fakeController(t *testing.T, secret, now string) int {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxies" || r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"proxies":{
			"egress-1":{"type":"Socks5","history":[{"delay":41}]},
			"egress-2":{"type":"Socks5","history":[{"delay":0}]},
			"egress":{"type":"Fallback","now":%q,"all":["egress-1","egress-2"]}}}`, now)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	var port int
	fmt.Sscanf(u.Port(), "%d", &port)
	return port
}

func groupRoot(t *testing.T, ctrlPort int) string {
	root := installedRoot(t)
	p := paths.Paths{Root: root}
	n, err := node.Parse([]byte(groupNode))
	if err != nil {
		t.Fatal(err)
	}
	n.ControllerPort = ctrlPort
	if err := node.Save(p.Node(), n); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.Env(), "MIHOMO_SECRET=s3cret\n", 0o640)
	return root
}

func TestRouteResolvesGroupThroughController(t *testing.T) {
	root := groupRoot(t, fakeController(t, "s3cret", "egress-2"))
	_, out := run(t, root, "route", "198.51.100.1", "--json")
	var r struct{ Outbound, Resolved, ResolvedError string }
	_ = json.Unmarshal([]byte(out), &r)
	if r.Outbound != "egress" || r.Resolved != "egress-2" || r.ResolvedError != "" {
		t.Fatalf("%s", out)
	}
}

func TestRouteGroupControllerDown(t *testing.T) {
	root := groupRoot(t, 1) // порт 1: никто не слушает
	code, out := run(t, root, "route", "198.51.100.1", "--json")
	if code != 0 {
		t.Fatalf("недоступный controller не должен быть ошибкой команды: %s", out)
	}
	if !strings.Contains(out, `"resolved_error"`) || !strings.Contains(out, `"outbound": "egress"`) {
		t.Fatalf("%s", out)
	}
}

// applied имитирует `apply`: рендерит конфиг, пишет mihomo.yaml и запись истории.
func applied(t *testing.T, root string) {
	t.Helper()
	p := paths.Paths{Root: root}
	n, err := node.Read(p.Node())
	if err != nil {
		t.Fatal(err)
	}
	f, err := rules.Read(p.Rules(), n.Names())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := render.Render(n, f, render.Options{Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.Mihomo(), string(cfg), 0o640)
	if _, err := apply.WriteHistory(p.History(), f, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestDiff(t *testing.T) {
	root := installedRoot(t)

	_, out := run(t, root, "diff", "--json")
	golden(t, "diff_never_applied", out)

	applied(t, root)
	_, out = run(t, root, "diff", "--json")
	golden(t, "diff_clean", out)

	rev := revisionOf(t, root)
	body := `{"default":"direct","rules":[{"match":"domain_suffix","value":"example.com","outbound":"direct"},{"match":"domain","value":"new.example.org","outbound":"egress"}]}`
	if code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev, "--json"); code != 0 {
		t.Fatal(out)
	}
	_, out = run(t, root, "diff", "--json")
	golden(t, "diff_pending", out)
}

func TestDiffNodeChangedAndReorder(t *testing.T) {
	root := installedRoot(t)
	applied(t, root)
	if code, out := run(t, root, "node", "set", "--file", nodeFile(t, groupNode), "--json"); code != 0 {
		t.Fatal(out)
	}
	_, out := run(t, root, "diff", "--json")
	if !strings.Contains(out, `"node_changed": true`) || !strings.Contains(out, `"pending": true`) {
		t.Fatalf("%s", out)
	}

	root = installedRoot(t)
	applied(t, root)
	rev := revisionOf(t, root)
	swapped := `{"default":"egress","rules":[{"match":"ip_cidr","value":"203.0.113.0/24","outbound":"egress"},{"match":"domain_suffix","value":"example.com","outbound":"direct"}]}`
	if code, out := run(t, root, "rules", "replace", "--file", ruleFile(t, swapped), "--if-revision", rev, "--json"); code != 0 {
		t.Fatal(out)
	}
	_, out = run(t, root, "diff", "--json")
	if !strings.Contains(out, `"reordered": true`) {
		t.Fatalf("%s", out)
	}
}

func TestDiffHistoryMissing(t *testing.T) {
	root := installedRoot(t)
	applied(t, root)
	if err := os.RemoveAll(paths.Paths{Root: root}.History()); err != nil {
		t.Fatal(err)
	}
	rev := revisionOf(t, root)
	body := `{"default":"direct","rules":[]}`
	run(t, root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev, "--json")
	_, out := run(t, root, "diff", "--json")
	if !strings.Contains(out, `"pending": true`) || !strings.Contains(out, `"changes_known": false`) {
		t.Fatalf("%s", out)
	}
}
