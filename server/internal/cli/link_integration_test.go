package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/paths"
)

func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// unitSSHArgs берёт ExecStart из настоящего юнита selfvpn-link@.service и подставляет
// значения из файла ссылки и тестовый корень: проверяется ровно то, что запустит systemd.
func unitSSHArgs(t *testing.T, root string, link *linkEnv) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(paths.Paths{Root: root}.Systemd(), "selfvpn-link@.service"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)ExecStart=(.*?)\n[A-Z]`).FindStringSubmatch(string(data))
	if m == nil {
		t.Fatal("в юните нет ExecStart")
	}
	line := strings.ReplaceAll(m[1], "\\\n", " ")
	vars := map[string]string{
		"LINK_HOST": link.Host, "LINK_PORT": fmt.Sprint(link.Port), "LINK_USER": link.User,
		"LOCAL_PORT": fmt.Sprint(link.LocalPort), "REMOTE_PORT": fmt.Sprint(link.RemotePort),
	}
	line = os.Expand(line, func(k string) string { return vars[k] })
	line = strings.ReplaceAll(line, "/var/lib/selfvpn", root+"/var/lib/selfvpn")
	line = strings.ReplaceAll(line, "/etc/selfvpn", root+"/etc/selfvpn")
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "/usr/bin/ssh" {
		t.Fatalf("неожиданный ExecStart: %q", line)
	}
	return fields[1:]
}

func startProc(t *testing.T, name string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = &buf, &buf
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c, &buf
}

func roundTrip(addr string) error {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		return err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != "ping" {
		return fmt.Errorf("получено %q", buf)
	}
	return nil
}

// TestLinkEndToEnd поднимает настоящий sshd и проходит цепочку keygen → authorize → add →
// проброс порта → ограничение permitopen → revoke.
func TestLinkEndToEnd(t *testing.T) {
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("нет sshd")
	}
	for _, b := range []string{"ssh", "ssh-keygen"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip("нет " + b)
		}
	}
	me, err := user.Current()
	if err != nil || !regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`).MatchString(me.Username) {
		t.Skip("имя пользователя не подходит для теста")
	}

	socksPort := echoServer(t) // «SOCKS-порт mihomo на egress»
	forbidden := echoServer(t) // порт, на который проброс разрешён быть не должен

	eg := newInstallEnv(t)
	if code, out := run(t, eg.root, "install", "--role", "egress", "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", fmt.Sprint(socksPort)); code != 0 {
		t.Fatal(out)
	}
	in := newInstallEnv(t)
	if code, out := run(t, in.root, "install", "--role", "ingress", "--release-dir", makeRelease(t, 1, "v1.19.2", true), "--socks-port", fmt.Sprint(listenPort(t))); code != 0 {
		t.Fatal(out)
	}
	egP, inP := paths.Paths{Root: eg.root}, paths.Paths{Root: in.root}

	// ключ ingress → доступ на egress
	code, out := run(t, in.root, "link", "keygen")
	if code != 0 {
		t.Fatal(out)
	}
	var kg struct {
		PublicKey string `json:"public_key"`
	}
	mustJSON(t, out, &kg)
	if code, out := run(t, eg.root, "link", "authorize", "--name", "egress-1", "--public-key", kg.PublicKey); code != 0 {
		t.Fatal(out)
	}

	// настоящий sshd, который смотрит в authorized_keys, созданный rulesd
	work := t.TempDir()
	hostKey := filepath.Join(work, "host")
	if o, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, o)
	}
	sshdPort := freePort(t)
	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile none
AuthorizedKeysFile %s
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
StrictModes no
UsePAM no
AllowUsers %s
AllowTcpForwarding yes
LogLevel ERROR
`, sshdPort, hostKey, egP.AuthorizedKeys(), me.Username)
	writeFile(t, filepath.Join(work, "sshd_config"), cfg, 0o600)
	_, sshdLog := startProc(t, sshd, "-D", "-e", "-f", filepath.Join(work, "sshd_config"))
	if !waitListen(sshdPort, 5*time.Second) {
		t.Fatalf("sshd не запустился: %s", sshdLog)
	}

	localPort := freePort(t)
	add := []string{"link", "add", "--name", "egress-1", "--host", "127.0.0.1", "--port", fmt.Sprint(sshdPort),
		"--user", me.Username, "--local-port", fmt.Sprint(localPort), "--remote-port", fmt.Sprint(socksPort),
		"--host-key-file", hostKey + ".pub", "--group", "egress"}
	// systemctl здесь заглушка, службу ссылки поднимем сами: сначала ответ link_unreachable
	code, out = run(t, in.root, add...)
	if code == 0 || decodeError(t, out)["code"] != "link_unreachable" {
		t.Fatalf("до запуска ssh: %d %s", code, out)
	}
	link, err := readLinkEnv(&Context{Paths: inP}, "egress-1")
	if err != nil {
		t.Fatal(err)
	}
	args := unitSSHArgs(t, in.root, link)
	tunnel, tunnelLog := startProc(t, "ssh", args...)
	if !waitListen(localPort, 8*time.Second) {
		t.Fatalf("проброс не поднялся: %s\nsshd: %s", tunnelLog, sshdLog)
	}
	if code, out := run(t, in.root, add...); code != 0 || !strings.Contains(out, `"listening": true`) {
		t.Fatalf("после запуска ssh: %d %s", code, out)
	}
	if err := roundTrip(fmt.Sprintf("127.0.0.1:%d", localPort)); err != nil {
		t.Fatalf("данные через проброс: %v\n%s\n%s", err, tunnelLog, sshdLog)
	}
	_, st := run(t, in.root, "status")
	if !strings.Contains(st, `"listening": true`) {
		t.Errorf("status: %s", st)
	}

	// permitopen: на чужой порт проброс не открывается
	other := freePort(t)
	forbArgs := append([]string{}, args...)
	for i, a := range forbArgs {
		if a == "-L" {
			forbArgs[i+1] = fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", other, forbidden)
		}
	}
	startProc(t, "ssh", forbArgs...)
	if !waitListen(other, 8*time.Second) {
		t.Fatal("локальный конец второго проброса не открылся")
	}
	if err := roundTrip(fmt.Sprintf("127.0.0.1:%d", other)); err == nil {
		t.Fatal("permitopen пропустил проброс на запрещённый порт")
	}

	// revoke: новый вход по этому ключу невозможен
	if code, out := run(t, eg.root, "link", "revoke", "--name", "egress-1"); code != 0 {
		t.Fatal(out)
	}
	third := freePort(t)
	revArgs := append([]string{}, args...)
	for i, a := range revArgs {
		if a == "-L" {
			revArgs[i+1] = fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", third, socksPort)
		}
	}
	denied := exec.Command("ssh", revArgs...)
	done := make(chan error, 1)
	go func() { done <- denied.Run() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ssh вошёл по отозванному ключу")
		}
	case <-time.After(10 * time.Second):
		_ = denied.Process.Kill()
		t.Fatal("ssh завис вместо отказа")
	}
	_ = tunnel
}

func mustJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
}
