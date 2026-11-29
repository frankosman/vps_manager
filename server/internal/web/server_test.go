package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

func testEnv(k string) string {
	if k == "PROXY_URL" {
		return "http://u:p@proxy.example:8080"
	}
	return ""
}

func newTestServer(t *testing.T, reload string) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "mihomo.yaml")
	s, err := New(Config{
		Role:      rules.RoleEgress,
		RulesPath: filepath.Join(dir, "rules.yaml"),
		OutPath:   out,
		ReloadCmd: reload,
		Getenv:    testEnv,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, out
}

func post(h http.Handler, host, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://"+host+path, strings.NewReader(form.Encode()))
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestGuardBlocksDNSRebinding(t *testing.T) {
	s, _ := newTestServer(t, "")
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:8080/", nil)
	req.Host = "evil.example:8080"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("чужой Host: код %d, want 403", rec.Code)
	}
}

func TestGuardAllowsLoopbackHosts(t *testing.T) {
	s, _ := newTestServer(t, "")
	// порт любой: на Mac может быть ssh -L 9000:127.0.0.1:8080
	for _, host := range []string{"127.0.0.1:8080", "localhost:9000", "[::1]:8080", "127.0.0.2:8080"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %s: код %d, want 200", host, rec.Code)
		}
	}
}

func TestGuardBlocksCSRF(t *testing.T) {
	s, _ := newTestServer(t, "")
	h := s.Handler()
	form := url.Values{"match": {"domain_suffix"}, "value": {"evil.com"}, "outbound": {"direct"}}
	cases := []map[string]string{
		{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
		{"Sec-Fetch-Site": "same-site"},
		{"Origin": "https://evil.example"},
		{"Origin": "null"},
	}
	for _, hdr := range cases {
		if rec := post(h, "127.0.0.1:8080", "/rules/add", form, hdr); rec.Code != http.StatusForbidden {
			t.Errorf("заголовки %v: код %d, want 403", hdr, rec.Code)
		}
	}
	_, f, err := s.loadRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Rules {
		if r.Value == "evil.com" {
			t.Fatal("cross-origin запрос всё-таки добавил правило")
		}
	}
}

func TestGuardAllowsSameOrigin(t *testing.T) {
	s, _ := newTestServer(t, "")
	h := s.Handler()
	form := url.Values{"match": {"domain_suffix"}, "value": {"example.org"}, "outbound": {"direct"}}
	for _, hdr := range []map[string]string{
		{"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:8080"},
		{"Origin": "http://127.0.0.1:8080"},
		{}, // curl
	} {
		if rec := post(h, "127.0.0.1:8080", "/rules/default", url.Values{"default": {"direct"}}, hdr); rec.Code != http.StatusSeeOther {
			t.Errorf("заголовки %v: код %d, want 303", hdr, rec.Code)
		}
	}
	if rec := post(h, "127.0.0.1:8080", "/rules/add", form, map[string]string{"Sec-Fetch-Site": "same-origin"}); rec.Code != http.StatusSeeOther {
		t.Fatalf("same-origin add: код %d", rec.Code)
	}
}

func TestApplyWritesConfig(t *testing.T) {
	s, out := newTestServer(t, "true")
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "MATCH,DIRECT") {
		t.Fatalf("конфиг без default:\n%s", data)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Fatalf("права конфига %v, want 0600 (там пароль)", fi.Mode().Perm())
	}
}

// reload падает на новом конфиге и проходит на старом: старый должен
// вернуться на место И быть перезагружен.
func TestApplyRollbackReloadsPrevious(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mihomo.yaml")
	log := filepath.Join(dir, "reload.log")
	reload := "echo run >> " + log + "; ! grep -q bad.example " + out
	s, err := New(Config{
		Role:      rules.RoleEgress,
		RulesPath: filepath.Join(dir, "rules.yaml"),
		OutPath:   out,
		ReloadCmd: reload,
		Getenv:    testEnv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.apply(); err != nil {
		t.Fatalf("первый apply: %v", err)
	}
	good, _ := os.ReadFile(out)

	n := node.FromLegacy(rules.RoleEgress, 0, "")
	f, _ := rules.Load(s.cfg.RulesPath, rules.RoleEgress, n.Names(), rules.OutDirect)
	f.Rules = append(f.Rules, rules.Rule{Match: rules.MatchDomain, Value: "bad.example", Outbound: rules.OutDirect})
	if err := rules.Save(s.cfg.RulesPath, f, n.Names()); err != nil {
		t.Fatal(err)
	}
	err = s.apply()
	if err == nil || !strings.Contains(err.Error(), "возвращён и перезагружен") {
		t.Fatalf("ожидался откат с повторным reload, got %v", err)
	}
	now, _ := os.ReadFile(out)
	if string(now) != string(good) {
		t.Fatal("после отката конфиг не прежний")
	}
	runs, _ := os.ReadFile(log)
	if n := strings.Count(string(runs), "run"); n != 3 {
		t.Fatalf("reload вызван %d раз, want 3 (первый apply, упавший, откат)", n)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Fatalf("права после отката %v, want 0600", fi.Mode().Perm())
	}
}

func TestApplyBothReloadsFail(t *testing.T) {
	s, out := newTestServer(t, "true")
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
	s.cfg.ReloadCmd = "false"
	err := s.apply()
	if err == nil || !strings.Contains(err.Error(), "может быть остановлен") {
		t.Fatalf("ожидалось предупреждение, что mihomo может лежать, got %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal("прежний конфиг должен остаться на месте")
	}
}
