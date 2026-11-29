package sshkeys

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func blob(typ string, payload []byte) string {
	b := make([]byte, 4, 64)
	binary.BigEndian.PutUint32(b, uint32(len(typ)))
	b = append(b, typ...)
	return base64.StdEncoding.EncodeToString(append(b, payload...))
}

func edKey() string {
	p := make([]byte, 4+32)
	binary.BigEndian.PutUint32(p, 32)
	for i := 4; i < len(p); i++ {
		p[i] = byte(i)
	}
	return blob(TypeEd25519, p)
}

func TestParsePublicKey(t *testing.T) {
	k := edKey()
	got, err := ParsePublicKey("ssh-ed25519 " + k + " selfvpn-link")
	if err != nil || got != "ssh-ed25519 "+k {
		t.Fatalf("%q %v", got, err)
	}
	bad := []string{
		"",
		"ssh-ed25519",
		"ssh-rsa " + k,
		"ssh-ed25519 !!!notbase64",
		"ssh-ed25519 " + blob("ssh-rsa", []byte{1, 2, 3}),
		"ssh-ed25519 " + blob(TypeEd25519, []byte{1, 2, 3}),
		`command="x" ssh-ed25519 ` + k + " c",
		"ssh-ed25519 " + k + " a b",
		"ssh-ed25519 " + k + "\nssh-ed25519 " + k,
	}
	for _, s := range bad {
		if _, err := ParsePublicKey(s); err == nil {
			t.Errorf("принят %q", s)
		}
	}
}

func TestParseHostKey(t *testing.T) {
	k := edKey()
	for _, s := range []string{"ssh-ed25519 " + k, "ssh-ed25519 " + k + " root@host", "example.org ssh-ed25519 " + k, "[example.org]:2222 ssh-ed25519 " + k} {
		got, err := ParseHostKey(s)
		if err != nil || got != "ssh-ed25519 "+k {
			t.Errorf("%q: %q %v", s, got, err)
		}
	}
	if _, err := ParseHostKey("example.org dsa-key " + k); err == nil {
		t.Error("принят неизвестный тип")
	}
}

func TestFingerprintShape(t *testing.T) {
	fp := Fingerprint("ssh-ed25519 " + edKey())
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) != len("SHA256:")+43 {
		t.Fatalf("%q", fp)
	}
}

func TestAuthorizedUpsertRemove(t *testing.T) {
	k := "ssh-ed25519 " + edKey()
	foreign := "ssh-ed25519 AAAA other@laptop"
	l1 := AuthorizedLine("a", k, 1080)
	if !strings.HasPrefix(l1, `restrict,port-forwarding,permitopen="127.0.0.1:1080" ssh-ed25519 `) || !strings.HasSuffix(l1, " link:a") {
		t.Fatal(l1)
	}
	out, ch := UpsertAuthorized([]byte(foreign+"\n"), "a", l1)
	if !ch || string(out) != foreign+"\n"+l1+"\n" {
		t.Fatalf("%q", out)
	}
	if _, ch := UpsertAuthorized(out, "a", l1); ch {
		t.Error("повторная запись изменила файл")
	}
	l2 := AuthorizedLine("a", k, 1081)
	out2, ch := UpsertAuthorized(out, "a", l2)
	if !ch || strings.Count(string(out2), "link:a") != 1 || !strings.Contains(string(out2), "1081") {
		t.Fatalf("%q", out2)
	}
	out3, _ := UpsertAuthorized(out2, "b", AuthorizedLine("b", k, 1080))
	if names := AuthorizedNames(out3); len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("%v", names)
	}
	left, ch := RemoveAuthorized(out3, "a")
	if !ch || strings.Contains(string(left), "link:a") || !strings.Contains(string(left), foreign) || !strings.Contains(string(left), "link:b") {
		t.Fatalf("%q", left)
	}
	if _, ch := RemoveAuthorized(left, "a"); ch {
		t.Error("повторное удаление изменило файл")
	}
	// имя-подстрока не должно задеть другую ссылку
	if _, ch := RemoveAuthorized(left, "bb"); ch {
		t.Error("удалена чужая строка")
	}
}

func TestKnownHosts(t *testing.T) {
	k1 := "ssh-ed25519 " + edKey()
	pat := HostPattern("203.0.113.5", 2222)
	if pat != "[203.0.113.5]:2222" || HostPattern("example.org", 22) != "example.org" {
		t.Fatal(pat)
	}
	out, ch := UpsertKnownHost(nil, pat, k1)
	if !ch || string(out) != pat+" "+k1+"\n" {
		t.Fatalf("%q", out)
	}
	if _, ch := UpsertKnownHost(out, pat, k1); ch {
		t.Error("повтор изменил файл")
	}
	left, ch := RemoveKnownHost(out, pat)
	if !ch || len(left) != 0 {
		t.Fatalf("%q", left)
	}
}

func TestValidators(t *testing.T) {
	for _, h := range []string{"example.org", "203.0.113.5", "::1", "2001:db8::1", "a-b.c"} {
		if !ValidHost(h) {
			t.Errorf("отвергнут %q", h)
		}
	}
	for _, h := range []string{"", "-oProxyCommand=x", "a b", "u@h", "a;b", "$(x)", ".x", "x."} {
		if ValidHost(h) {
			t.Errorf("принят %q", h)
		}
	}
	if !ValidUser("selfvpn-link") || ValidUser("Root") || ValidUser("-x") || ValidUser("a b") {
		t.Error("ValidUser")
	}
	if !ValidName("egress-1") || ValidName("a/b") || ValidName("") || ValidName("-a") {
		t.Error("ValidName")
	}
}
