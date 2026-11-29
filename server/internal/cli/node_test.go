package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/feerichnii/vps_manager/server/internal/paths"
)

const groupNode = `role: ingress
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
`

func TestNodeShow(t *testing.T) {
	code, out := run(t, installedRoot(t), "node", "show", "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "node_show", out)
}

func TestNodeShowNotInstalled(t *testing.T) {
	code, out := run(t, t.TempDir(), "node", "show", "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "not_installed" {
		t.Fatalf("%v", e)
	}
}

func nodeFile(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "node.in.yaml")
	writeFile(t, p, content, 0o600)
	return p
}

func TestNodeSetAddsFallbackGroup(t *testing.T) {
	root := installedRoot(t)
	code, out := run(t, root, "node", "set", "--file", nodeFile(t, groupNode), "--json")
	if code != 0 {
		t.Fatalf("код %d: %s", code, out)
	}
	golden(t, "node_set", out)

	_, out = run(t, root, "node", "show", "--json")
	if !strings.Contains(out, `"egress-2"`) || !strings.Contains(out, `"fallback"`) {
		t.Fatalf("новая группа не сохранилась:\n%s", out)
	}
	// повторная запись того же — без изменений
	_, out = run(t, root, "node", "set", "--file", nodeFile(t, groupNode), "--json")
	if !strings.Contains(out, `"changed": false`) {
		t.Fatalf("повторный set: %s", out)
	}
}

func TestNodeSetValidationError(t *testing.T) {
	root := installedRoot(t)
	code, out := run(t, root, "node", "set", "--file", nodeFile(t, "role: ingress\noutbounds:\n - {name: a, type: vmess, address: h.example:1}\n"), "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "validation" {
		t.Fatalf("%v", e)
	}
	golden(t, "error_validation", out)
}

func TestNodeSetRevisionConflict(t *testing.T) {
	root := installedRoot(t)
	code, out := run(t, root, "node", "set", "--file", nodeFile(t, groupNode), "--if-revision", "sha256:stale", "--json")
	if code == 0 {
		t.Fatal("ожидался конфликт")
	}
	if e := decodeError(t, out); e["code"] != "revision_conflict" {
		t.Fatalf("%v", e)
	}
}

func TestNodeSetRejectsRoleChange(t *testing.T) {
	code, out := run(t, installedRoot(t), "node", "set", "--file", nodeFile(t, "role: egress\n"), "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка")
	}
	if e := decodeError(t, out); e["code"] != "validation" || !strings.Contains(e["message"].(string), "роль") {
		t.Fatalf("%v", e)
	}
}

func TestNodeSetRejectsRemovingUsedOutbound(t *testing.T) {
	root := installedRoot(t)
	// rules.yaml ссылается на egress; новый node.yaml его убирает
	code, out := run(t, root, "node", "set", "--file", nodeFile(t, "role: ingress\noutbounds:\n - {name: other, type: socks5, address: 127.0.0.1:1}\n"), "--json")
	if code == 0 {
		t.Fatal("ожидалась ошибка: правила используют egress")
	}
	if e := decodeError(t, out); e["code"] != "validation" {
		t.Fatalf("%v", e)
	}
	data, _ := os.ReadFile(paths.Paths{Root: root}.Node())
	if !strings.Contains(string(data), "name: egress") {
		t.Fatal("node.yaml не должен меняться при ошибке")
	}
}
