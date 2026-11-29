package cli

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
)

func edKeyB64(seed byte) string {
	typ := "ssh-ed25519"
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(len(typ)))
	b = append(b, typ...)
	p := make([]byte, 4+32)
	binary.BigEndian.PutUint32(p, 32)
	for i := 4; i < len(p); i++ {
		p[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(append(b, p...))
}

func edKey(seed byte) string { return "ssh-ed25519 " + edKeyB64(seed) }

func listenPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func installRole(t *testing.T, role string) *installEnv {
	t.Helper()
	e := newInstallEnv(t)
	code, out := run(t, e.root, "install", "--role", role, "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", fmt.Sprint(e.port))
	if code != 0 {
		t.Fatal(out)
	}
	return e
}

func hostKeyFile(t *testing.T, seed byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "host.pub")
	writeFile(t, f, edKey(seed)+" root@egress\n", 0o644)
	return f
}

func TestLinkKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("нет ssh-keygen")
	}
	e := installRole(t, "ingress")
	code, out := run(t, e.root, "link", "keygen")
	if code != 0 {
		t.Fatal(out)
	}
	var r struct {
		PublicKey   string `json:"public_key"`
		Fingerprint string
		Created     bool
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || !r.Created || !strings.HasPrefix(r.PublicKey, "ssh-ed25519 ") || !strings.HasPrefix(r.Fingerprint, "SHA256:") {
		t.Fatalf("%v: %s", err, out)
	}
	if strings.Contains(r.PublicKey, "selfvpn-link") {
		t.Errorf("комментарий не должен попадать в ответ: %s", r.PublicKey)
	}
	_, out2 := run(t, e.root, "link", "keygen")
	var r2 struct {
		PublicKey string `json:"public_key"`
		Created   bool
	}
	_ = json.Unmarshal([]byte(out2), &r2)
	if r2.Created || r2.PublicKey != r.PublicKey {
		t.Fatalf("повторный keygen должен вернуть тот же ключ:\n%s", out2)
	}
	if fi, err := os.Stat(paths.Paths{Root: e.root}.LinkKey()); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("закрытый ключ: %v %v", fi, err)
	}

	eg := installRole(t, "egress")
	code, out = run(t, eg.root, "link", "keygen")
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Fatalf("на egress keygen не нужен: %d %s", code, out)
	}
}

func TestLinkAuthorizeRevoke(t *testing.T) {
	e := installRole(t, "egress")
	p := paths.Paths{Root: e.root}
	writeFile(t, p.HostKeyPub(), edKey(9)+" root@egress\n", 0o644)

	code, out := run(t, e.root, "link", "authorize", "--name", "egress-1", "--public-key", edKey(1)+" selfvpn-link")
	if code != 0 {
		t.Fatal(out)
	}
	goldenNorm(t, "link_authorize", strings.ReplaceAll(out, fmt.Sprint(e.port), "11111"))

	ak, _ := os.ReadFile(p.AuthorizedKeys())
	want := fmt.Sprintf(`restrict,port-forwarding,permitopen="127.0.0.1:%d" %s link:egress-1`+"\n", e.port, edKey(1))
	if string(ak) != want {
		t.Fatalf("authorized_keys:\n%q\nожидалось\n%q", ak, want)
	}
	if fi, _ := os.Stat(p.AuthorizedKeys()); fi.Mode().Perm() != 0o600 {
		t.Errorf("права authorized_keys %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(p.LinkSSHDir()); fi.Mode().Perm() != 0o700 {
		t.Errorf("права .ssh %v", fi.Mode().Perm())
	}
	ua, _ := os.ReadFile(filepath.Join(e.state, "useradd"))
	um, _ := os.ReadFile(filepath.Join(e.state, "usermod"))
	if !strings.Contains(string(ua), "selfvpn-link") || !strings.Contains(string(um), "-p * selfvpn-link") {
		t.Errorf("useradd=%q usermod=%q", ua, um)
	}

	// повтор ничего не меняет; второй ключ добавляется рядом
	_, out = run(t, e.root, "link", "authorize", "--name", "egress-1", "--public-key", edKey(1))
	if !strings.Contains(out, `"changed": false`) {
		t.Errorf("повтор: %s", out)
	}
	if code, out := run(t, e.root, "link", "authorize", "--name", "egress-2", "--public-key", edKey(2)); code != 0 {
		t.Fatal(out)
	}
	ak, _ = os.ReadFile(p.AuthorizedKeys())
	if strings.Count(string(ak), "\n") != 2 {
		t.Fatalf("%q", ak)
	}

	_, st := run(t, e.root, "status")
	if !strings.Contains(st, `"egress-1"`) || !strings.Contains(st, `"egress-2"`) {
		t.Errorf("status не показал выданные доступы: %s", st)
	}

	code, out = run(t, e.root, "link", "revoke", "--name", "egress-1")
	if code != 0 || !strings.Contains(out, `"changed": true`) || !strings.Contains(out, `"sessions_dropped": true`) {
		t.Fatalf("revoke: %d %s", code, out)
	}
	ak, _ = os.ReadFile(p.AuthorizedKeys())
	if strings.Contains(string(ak), "egress-1") || !strings.Contains(string(ak), "link:egress-2") {
		t.Fatalf("после revoke: %q", ak)
	}
	if pk, _ := os.ReadFile(filepath.Join(e.state, "pkill")); strings.TrimSpace(string(pk)) != "-u selfvpn-link" {
		t.Errorf("pkill: %q", pk)
	}
	_, out = run(t, e.root, "link", "revoke", "--name", "egress-1")
	if !strings.Contains(out, `"changed": false`) || !strings.Contains(out, `"sessions_dropped": false`) {
		t.Errorf("повторный revoke: %s", out)
	}
}

func TestLinkAuthorizeRejects(t *testing.T) {
	e := installRole(t, "egress")
	bad := map[string][]string{
		"rsa":            {"--name", "a", "--public-key", "ssh-rsa " + edKeyB64(1)},
		"base64":         {"--name", "a", "--public-key", "ssh-ed25519 ###"},
		"опции":          {"--name", "a", "--public-key", `command="id" ` + edKey(1)},
		"два ключа":      {"--name", "a", "--public-key", edKey(1) + "\n" + edKey(2)},
		"имя":            {"--name", "../x", "--public-key", edKey(1)},
		"имя с пробелом": {"--name", "a b", "--public-key", edKey(1)},
	}
	for name, args := range bad {
		code, out := run(t, e.root, append([]string{"link", "authorize"}, args...)...)
		if code == 0 || decodeError(t, out)["code"] != "validation" {
			t.Errorf("%s: код %d: %s", name, code, out)
		}
	}
	if _, err := os.Stat(paths.Paths{Root: e.root}.AuthorizedKeys()); err == nil {
		t.Error("отклонённый ключ не должен создавать authorized_keys")
	}
	in := installRole(t, "ingress")
	code, out := run(t, in.root, "link", "authorize", "--name", "a", "--public-key", edKey(1))
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Errorf("на ingress authorize не нужен: %d %s", code, out)
	}
}

func linkNode(t *testing.T, root string) *node.Node {
	t.Helper()
	n, err := node.Read(paths.Paths{Root: root}.Node())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLinkAddGroupAndRemove(t *testing.T) {
	e := installRole(t, "ingress")
	p := paths.Paths{Root: e.root}
	p1, p2 := listenPort(t), listenPort(t)
	hk := hostKeyFile(t, 5)

	code, out := run(t, e.root, "link", "add", "--name", "egress-1", "--host", "203.0.113.5", "--port", "2222",
		"--local-port", fmt.Sprint(p1), "--host-key-file", hk, "--group", "egress")
	if code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	goldenNorm(t, "link_add", strings.ReplaceAll(out, fmt.Sprint(p1), "11111"))
	if code, out := run(t, e.root, "link", "add", "--name", "egress-2", "--host", "198.51.100.7",
		"--local-port", fmt.Sprint(p2), "--host-key-file", hk, "--group", "egress"); code != 0 {
		t.Fatalf("%d %s", code, out)
	}

	n := linkNode(t, e.root)
	g := n.Find("egress")
	if g == nil || g.Type != node.TypeFallback || strings.Join(g.Members, ",") != "egress-1,egress-2" {
		t.Fatalf("группа: %+v", g)
	}
	if o := n.Find("egress-1"); o == nil || o.Type != node.TypeSocks5 || o.Address != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("выход: %+v", o)
	}
	env, _ := os.ReadFile(p.LinkEnv("egress-1"))
	wantEnv := fmt.Sprintf("LINK_HOST=203.0.113.5\nLINK_PORT=2222\nLINK_USER=selfvpn-link\nLOCAL_PORT=%d\nREMOTE_PORT=1080\n", p1)
	if string(env) != wantEnv {
		t.Fatalf("env ссылки:\n%s", env)
	}
	kh, _ := os.ReadFile(p.KnownHosts())
	if !strings.Contains(string(kh), "[203.0.113.5]:2222 "+edKey(5)) || !strings.Contains(string(kh), "198.51.100.7 "+edKey(5)) {
		t.Fatalf("known_hosts:\n%s", kh)
	}
	if !contains(e.logLines(t), "enable --now selfvpn-link@egress-1.service") {
		t.Errorf("systemctl: %v", e.logLines(t))
	}

	// группа попадает в конфиг mihomo
	if code, out := run(t, e.root, "apply"); code != 0 {
		t.Fatal(out)
	}
	cfg, _ := os.ReadFile(p.Mihomo())
	if !strings.Contains(string(cfg), "type: fallback") || !strings.Contains(string(cfg), "egress-2") {
		t.Fatalf("mihomo.yaml без группы:\n%s", cfg)
	}

	// повтор того же вызова ничего не меняет
	code, out = run(t, e.root, "link", "add", "--name", "egress-1", "--host", "203.0.113.5", "--port", "2222",
		"--local-port", fmt.Sprint(p1), "--host-key-file", hk, "--group", "egress")
	if code != 0 || !strings.Contains(out, `"changed": false`) {
		t.Errorf("повторный add: %d %s", code, out)
	}

	// правила ссылаются на группу: удалять выход нельзя
	rev := revisionOf(t, e.root)
	body := `{"default":"egress","rules":[]}`
	if code, out := run(t, e.root, "rules", "replace", "--file", ruleFile(t, body), "--if-revision", rev); code != 0 {
		t.Fatal(out)
	}
	code, out = run(t, e.root, "link", "remove", "--name", "egress-1")
	if code != 0 {
		t.Fatalf("egress-1 один из двух: %s", out)
	}
	code, out = run(t, e.root, "link", "remove", "--name", "egress-2")
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Fatalf("последняя ссылка группы, на которую ссылаются правила: %d %s", code, out)
	}
	if linkNode(t, e.root).Find("egress-2") == nil {
		t.Fatal("отказ в удалении не должен менять node.yaml")
	}
	if _, err := os.Stat(p.LinkEnv("egress-2")); err != nil {
		t.Fatal("отказ в удалении не должен трогать файл ссылки")
	}

	// после смены default ссылки и группа удаляются целиком
	rev = revisionOf(t, e.root)
	if code, out := run(t, e.root, "rules", "replace", "--file", ruleFile(t, `{"default":"direct","rules":[]}`), "--if-revision", rev); code != 0 {
		t.Fatal(out)
	}
	code, out = run(t, e.root, "link", "remove", "--name", "egress-2")
	if code != 0 {
		t.Fatal(out)
	}
	goldenNorm(t, "link_remove", out)
	if n := linkNode(t, e.root); n.Find("egress") != nil || n.Find("egress-2") != nil {
		t.Errorf("остались выходы: %+v", n.Outbounds)
	}
	if _, err := os.Stat(p.LinkEnv("egress-2")); err == nil {
		t.Error("файл ссылки остался")
	}
	if kh, _ := os.ReadFile(p.KnownHosts()); strings.Contains(string(kh), "198.51.100.7") {
		t.Errorf("ключ неиспользуемого сервера остался:\n%s", kh)
	}
	if !contains(e.logLines(t), "disable --now selfvpn-link@egress-2.service") {
		t.Errorf("systemctl: %v", e.logLines(t))
	}
	_, out = run(t, e.root, "link", "remove", "--name", "egress-2")
	if !strings.Contains(out, `"changed": false`) {
		t.Errorf("повторный remove: %s", out)
	}
}

func contains(lines []string, v string) bool {
	for _, l := range lines {
		if l == v {
			return true
		}
	}
	return false
}

func TestLinkAddRejects(t *testing.T) {
	e := installRole(t, "ingress")
	hk := hostKeyFile(t, 5)
	port := fmt.Sprint(listenPort(t))
	base := []string{"link", "add", "--name", "a", "--host", "203.0.113.5", "--local-port", port, "--host-key-file", hk}
	with := func(rep map[string]string) []string {
		out := append([]string{}, base...)
		for i := 2; i < len(out)-1; i += 2 {
			if v, ok := rep[out[i]]; ok {
				out[i+1] = v
			}
		}
		return out
	}
	badKey := filepath.Join(t.TempDir(), "bad.pub")
	writeFile(t, badKey, "ssh-ed25519 !!!\n", 0o644)
	cases := map[string][]string{
		"хост с опцией":    with(map[string]string{"--host": "-oProxyCommand=id"}),
		"хост с @":         with(map[string]string{"--host": "u@h"}),
		"имя":              with(map[string]string{"--name": "a/b"}),
		"ключ сервера":     with(map[string]string{"--host-key-file": badKey}),
		"нет файла ключа":  with(map[string]string{"--host-key-file": "/nonexistent"}),
		"порт контроллера": with(map[string]string{"--local-port": "9090"}),
		"порт SOCKS узла":  with(map[string]string{"--local-port": fmt.Sprint(e.port)}),
	}
	for name, args := range cases {
		code, out := run(t, e.root, args...)
		if code == 0 || decodeError(t, out)["code"] != "validation" {
			t.Errorf("%s: код %d: %s", name, code, out)
		}
	}
	if n := linkNode(t, e.root); len(n.Outbounds) != 0 {
		t.Errorf("отказ изменил node.yaml: %+v", n.Outbounds)
	}
	if names := linkEnvNames(&Context{Paths: paths.Paths{Root: e.root}}); len(names) != 0 {
		t.Errorf("отказ оставил файлы ссылок: %v", names)
	}

	// два разных имени на одном локальном порту
	if code, out := run(t, e.root, base...); code != 0 {
		t.Fatal(out)
	}
	clash := with(map[string]string{"--name": "b"})
	code, out := run(t, e.root, clash...)
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Errorf("конфликт портов: %d %s", code, out)
	}
	// выход с таким именем уже есть, но это не ссылка
	n := linkNode(t, e.root)
	n.Outbounds = append(n.Outbounds, node.Outbound{Name: "proxy", Type: node.TypeHTTP, FromEnv: "PROXY_URL"})
	if err := node.Save(paths.Paths{Root: e.root}.Node(), n); err != nil {
		t.Fatal(err)
	}
	code, out = run(t, e.root, with(map[string]string{"--name": "proxy", "--local-port": fmt.Sprint(listenPort(t))})...)
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Errorf("перезапись чужого выхода: %d %s", code, out)
	}
	// на egress ссылки не добавляют
	eg := installRole(t, "egress")
	code, out = run(t, eg.root, base...)
	if code == 0 || decodeError(t, out)["code"] != "validation" {
		t.Errorf("link add на egress: %d %s", code, out)
	}
}

func TestLinkAddUnreachableKeepsConfig(t *testing.T) {
	e := installRole(t, "ingress")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // порт свободен: ссылка не поднимется

	code, out := run(t, e.root, "link", "add", "--name", "a", "--host", "203.0.113.5", "--local-port", fmt.Sprint(port), "--host-key-file", hostKeyFile(t, 5))
	if code == 0 || decodeError(t, out)["code"] != "link_unreachable" {
		t.Fatalf("%d %s", code, out)
	}
	if linkNode(t, e.root).Find("a") == nil {
		t.Error("служба продолжит попытки, поэтому настройка должна остаться")
	}
}

func TestLinkAddAutoPort(t *testing.T) {
	e := installRole(t, "ingress")
	code, _ := run(t, e.root, "link", "add", "--name", "a", "--host", "203.0.113.5", "--host-key-file", hostKeyFile(t, 5))
	if code == 0 {
		t.Fatal("порт не слушается, ожидался link_unreachable")
	}
	o := linkNode(t, e.root).Find("a")
	if o == nil || !regexp.MustCompile(`^127\.0\.0\.1:161\d\d$`).MatchString(o.Address) {
		t.Fatalf("выход: %+v", o)
	}
}

func TestStatusReportsLinksAndGroups(t *testing.T) {
	e := installRole(t, "ingress")
	p := paths.Paths{Root: e.root}
	hk := hostKeyFile(t, 5)
	for _, name := range []string{"egress-1", "egress-2"} {
		port := listenPort(t)
		if code, out := run(t, e.root, "link", "add", "--name", name, "--host", "203.0.113.5", "--local-port", fmt.Sprint(port),
			"--host-key-file", hk, "--group", "egress"); code != 0 {
			t.Fatal(out)
		}
	}
	n := linkNode(t, e.root)
	n.ControllerPort = fakeController(t, "s3cret", "egress-1")
	if err := node.Save(p.Node(), n); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.Env(), "MIHOMO_SECRET=s3cret\n", 0o640)

	code, out := run(t, e.root, "status")
	if code != 0 {
		t.Fatal(out)
	}
	var st struct {
		Mihomo struct{ Active, Controller bool }
		Links  []struct {
			Name      string
			Unit      string
			Listening bool
			Alive     *bool
			DelayMS   int `json:"delay_ms"`
		}
		Groups []struct {
			Name    string
			Now     string
			Members []struct {
				Name  string
				Alive *bool
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err, out)
	}
	if !st.Mihomo.Active || !st.Mihomo.Controller || len(st.Links) != 2 {
		t.Fatalf("%s", out)
	}
	l1, l2 := st.Links[0], st.Links[1]
	if l1.Name != "egress-1" || !l1.Listening || l1.Unit != "active" || l1.Alive == nil || !*l1.Alive || l1.DelayMS != 41 {
		t.Errorf("egress-1: %+v", l1)
	}
	if l2.Name != "egress-2" || l2.Alive == nil || *l2.Alive {
		t.Errorf("egress-2 должна быть недоступна: %+v", l2)
	}
	if len(st.Groups) != 1 || st.Groups[0].Now != "egress-1" || len(st.Groups[0].Members) != 2 {
		t.Errorf("группы: %+v", st.Groups)
	}

	// контроллер недоступен: статус всё равно отвечает
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	n.ControllerPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_ = node.Save(p.Node(), n)
	code, out = run(t, e.root, "status")
	if code != 0 || !strings.Contains(out, `"controller": false`) {
		t.Errorf("без контроллера: %d %s", code, out)
	}
}
