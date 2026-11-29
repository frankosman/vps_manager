package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/envfile"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/sshkeys"
	"github.com/feerichnii/vps_manager/server/internal/system"
	"github.com/feerichnii/vps_manager/server/internal/units"
)

const (
	autoLocalPortBase = 16100
	defaultLinkWait   = 10 * time.Second
)

// linkEnv — содержимое /etc/selfvpn/links/<name>.env, которое читает юнит selfvpn-link@.
type linkEnv struct {
	Host       string
	Port       int
	User       string
	LocalPort  int
	RemotePort int
}

func (l linkEnv) render() string {
	return fmt.Sprintf("LINK_HOST=%s\nLINK_PORT=%d\nLINK_USER=%s\nLOCAL_PORT=%d\nREMOTE_PORT=%d\n",
		l.Host, l.Port, l.User, l.LocalPort, l.RemotePort)
}

func readLinkEnv(ctx *Context, name string) (*linkEnv, error) {
	data, err := os.ReadFile(linkEnvPath(ctx, name))
	if err != nil {
		return nil, err
	}
	m := envfile.Parse(string(data))
	l := &linkEnv{Host: m["LINK_HOST"], User: m["LINK_USER"]}
	var ok1, ok2, ok3 bool
	l.Port, ok1 = parsePort(m["LINK_PORT"])
	l.LocalPort, ok2 = parsePort(m["LOCAL_PORT"])
	l.RemotePort, ok3 = parsePort(m["REMOTE_PORT"])
	if l.Host == "" || !ok1 || !ok2 || !ok3 {
		return nil, fmt.Errorf("файл %s повреждён", linkEnvPath(ctx, name))
	}
	return l, nil
}

func waitListen(port int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func readOrEmpty(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

type linkAddResult struct {
	Name         string   `json:"name"`
	Unit         string   `json:"unit"`
	Address      string   `json:"address"`
	LocalPort    int      `json:"local_port"`
	Group        string   `json:"group,omitempty"`
	Members      []string `json:"members,omitempty"`
	Changed      bool     `json:"changed"`
	Listening    bool     `json:"listening"`
	HostKeyPrint string   `json:"host_key_fingerprint"`
	NodeRevision string   `json:"node_revision"`
}

// cmdLinkAdd описывает ssh-ссылку на egress: ключ сервера, юнит и выход socks5 в node.yaml.
func cmdLinkAdd(ctx *Context, args []string) (any, error) {
	fs := newFlags("link add")
	name := fs.String("name", "", "имя ссылки и выхода")
	host := fs.String("host", "", "адрес egress")
	port := fs.Int("port", 22, "порт sshd на egress")
	user := fs.String("user", paths.LinkUser, "пользователь на egress")
	local := fs.Int("local-port", 0, "локальный порт проброса (по умолчанию свободный, начиная с 16100)")
	remote := fs.Int("remote-port", node.DefaultSocksPort, "SOCKS-порт mihomo на egress")
	hostKeyFile := fs.String("host-key-file", "", "файл с публичным ключом сервера egress")
	group := fs.String("group", "", "добавить выход в группу fallback с этим именем (создаётся при необходимости)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" || *host == "" || *hostKeyFile == "" {
		return nil, usageError{"link add --name N --host H [--port 22] [--user U] [--local-port L] [--remote-port 1080] --host-key-file F [--group G]"}
	}
	switch {
	case !sshkeys.ValidName(*name):
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя ссылки %q", *name)
	case !sshkeys.ValidHost(*host):
		return nil, apperr.Newf(apperr.Validation, "недопустимый адрес %q", *host)
	case !sshkeys.ValidUser(*user):
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя пользователя %q", *user)
	case *port < 1 || *port > 65535 || *remote < 1 || *remote > 65535 || *local < 0 || *local > 65535:
		return nil, apperr.New(apperr.Validation, "порт вне диапазона 1..65535")
	case *group != "" && !sshkeys.ValidName(*group):
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя группы %q", *group)
	case *group == *name:
		return nil, apperr.New(apperr.Validation, "группа и ссылка не могут называться одинаково")
	}
	hk, err := os.ReadFile(*hostKeyFile)
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "не удалось прочитать --host-key-file", err)
	}
	hostKey, err := sshkeys.ParseHostKey(string(hk))
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "ключ сервера не принят", err)
	}

	n, err := requireRole(ctx, rules.RoleIngress, "link add")
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(ctx.Paths.Systemd(), units.LinkName)); err != nil {
		return nil, apperr.New(apperr.NotInstalled, "юнит selfvpn-link@.service не установлен: выполните install")
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	used := map[int]string{n.SocksPort: "socks_port", n.ControllerPort: "controller_port"}
	for _, other := range linkEnvNames(ctx) {
		if other == *name {
			continue
		}
		if l, err := readLinkEnv(ctx, other); err == nil {
			used[l.LocalPort] = "ссылка " + other
		}
	}
	localPort := *local
	if localPort == 0 {
		if old, err := readLinkEnv(ctx, *name); err == nil {
			localPort = old.LocalPort
		} else {
			for localPort = autoLocalPortBase; used[localPort] != "" || ctx.portBusy(localPort); localPort++ {
			}
		}
	}
	if what, clash := used[localPort]; clash {
		return nil, apperr.Newf(apperr.Validation, "локальный порт %d уже занят (%s)", localPort, what)
	}

	oldNode, err := n.Marshal()
	if err != nil {
		return nil, apperr.Wrap(apperr.Internal, "node.yaml не сериализован", err)
	}
	address := fmt.Sprintf("127.0.0.1:%d", localPort)
	switch o := n.Find(*name); {
	case o == nil:
		n.Outbounds = append(n.Outbounds, node.Outbound{Name: *name, Type: node.TypeSocks5, Address: address})
	case o.Type == node.TypeSocks5 && o.FromEnv == "":
		o.Address = address
	default:
		return nil, apperr.Newf(apperr.Validation, "выход %q уже есть в node.yaml и это не ссылка socks5", *name)
	}
	var members []string
	if *group != "" {
		switch g := n.Find(*group); {
		case g == nil:
			n.Outbounds = append(n.Outbounds, node.Outbound{Name: *group, Type: node.TypeFallback, Members: []string{*name}})
		case g.Type != node.TypeFallback:
			return nil, apperr.Newf(apperr.Validation, "группа %q уже есть и это не fallback", *group)
		default:
			if !containsStr(g.Members, *name) {
				g.Members = append(g.Members, *name)
			}
		}
		members = n.Find(*group).Members
	}
	n.Normalize()
	if err := n.Validate(); err != nil {
		return nil, apperr.Wrap(apperr.Validation, "node.yaml после добавления не проходит проверку", err)
	}

	// запись: known_hosts, env ссылки, node.yaml
	p := ctx.Paths
	khOld, err := readOrEmpty(p.KnownHosts())
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось прочитать known_hosts", err)
	}
	khNew, khChanged := sshkeys.UpsertKnownHost(khOld, sshkeys.HostPattern(*host, *port), hostKey)
	envOld, _ := readOrEmpty(linkEnvPath(ctx, *name))
	envNew := linkEnv{Host: *host, Port: *port, User: *user, LocalPort: localPort, RemotePort: *remote}.render()
	envChanged := string(envOld) != envNew
	nodeNew, err := n.Marshal()
	if err != nil {
		return nil, apperr.Wrap(apperr.Internal, "node.yaml не сериализован", err)
	}
	nodeChanged := string(nodeNew) != string(oldNode)

	revert := func() {
		if khChanged {
			_ = restoreFile(p.KnownHosts(), khOld, 0o640)
		}
		if envChanged {
			_ = restoreFile(linkEnvPath(ctx, *name), envOld, 0o640)
		}
		if nodeChanged {
			_ = restoreFile(p.Node(), oldNode, 0o640)
		}
	}
	if khChanged {
		if err := fsutil.WriteFileAtomic(p.KnownHosts(), khNew, 0o640, paths.ServiceUser); err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать known_hosts", err)
		}
	}
	if envChanged {
		if err := fsutil.WriteFileAtomic(linkEnvPath(ctx, *name), []byte(envNew), 0o640, paths.ServiceUser); err != nil {
			revert()
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать файл ссылки", err)
		}
	}
	if nodeChanged {
		if err := node.Save(p.Node(), n); err != nil {
			revert()
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать node.yaml", err)
		}
	}

	unit := paths.LinkUnit(*name)
	wasActive := system.IsActive(unit)
	enOut, _ := system.Systemctl("is-enabled", unit)
	wasEnabled := strings.TrimSpace(string(enOut)) == "enabled"
	if out, err := system.Systemctl("enable", "--now", unit); err != nil {
		revert()
		return nil, apperr.New(apperr.Internal, "не удалось запустить "+unit).WithDetail(system.Tail(out))
	}
	if wasActive && (envChanged || khChanged) {
		if out, err := system.Systemctl("restart", unit); err != nil {
			return nil, apperr.New(apperr.Internal, "не удалось перезапустить "+unit).WithDetail(system.Tail(out))
		}
	}

	rev, _ := n.Revision()
	res := linkAddResult{
		Name: *name, Unit: unit, Address: address, LocalPort: localPort, Group: *group, Members: members,
		Changed:      khChanged || envChanged || nodeChanged || !wasEnabled,
		HostKeyPrint: sshkeys.Fingerprint(hostKey), NodeRevision: rev,
	}
	wait := ctx.Env.PortWait
	if wait == 0 {
		wait = defaultLinkWait
	}
	res.Listening = waitListen(localPort, wait)
	if !res.Listening {
		detail := "порт " + address + " не открылся"
		if out, err := system.Run("journalctl", "-u", unit, "-n", "5", "--no-pager"); err == nil {
			detail += "\n" + system.Tail(out)
		}
		return nil, apperr.New(apperr.LinkUnreachable,
			"ссылка записана, но связь с egress не поднялась (служба продолжит попытки)").WithDetail(detail)
	}
	return res, nil
}

func restoreFile(path string, data []byte, mode os.FileMode) error {
	if data == nil {
		return os.Remove(path)
	}
	return fsutil.WriteFileAtomic(path, data, mode, paths.ServiceUser)
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

type linkRemoveResult struct {
	Name          string   `json:"name"`
	Changed       bool     `json:"changed"`
	RemovedGroups []string `json:"removed_groups"`
}

// removeOutbound убирает выход name из node.yaml и из групп; опустевшие группы удаляются.
func removeOutbound(n *node.Node, name string) (removedGroups []string, found bool) {
	gone := map[string]bool{}
	if n.Find(name) != nil {
		gone[name] = true
		found = true
	}
	for changed := true; changed; {
		changed = false
		for i := range n.Outbounds {
			o := &n.Outbounds[i]
			if gone[o.Name] || !o.IsGroup() {
				continue
			}
			kept := o.Members[:0:0]
			for _, m := range o.Members {
				if !gone[m] {
					kept = append(kept, m)
				}
			}
			if len(kept) != len(o.Members) {
				o.Members = kept
				changed = true
			}
			if len(kept) == 0 {
				gone[o.Name] = true
				removedGroups = append(removedGroups, o.Name)
				changed = true
			}
		}
	}
	list := n.Outbounds[:0:0]
	for _, o := range n.Outbounds {
		if !gone[o.Name] {
			list = append(list, o)
		}
	}
	n.Outbounds = list
	return removedGroups, found
}

// cmdLinkRemove останавливает ссылку и убирает её из node.yaml. Если на неё ссылаются правила, ничего не меняется.
func cmdLinkRemove(ctx *Context, args []string) (any, error) {
	fs := newFlags("link remove")
	name := fs.String("name", "", "имя ссылки")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" {
		return nil, usageError{"link remove --name N"}
	}
	if !sshkeys.ValidName(*name) {
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя ссылки %q", *name)
	}
	n, err := requireRole(ctx, rules.RoleIngress, "link remove")
	if err != nil {
		return nil, err
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	p := ctx.Paths
	res := linkRemoveResult{Name: *name, RemovedGroups: []string{}}
	env, _ := readLinkEnv(ctx, *name)
	oldNode, err := n.Marshal()
	if err != nil {
		return nil, apperr.Wrap(apperr.Internal, "node.yaml не сериализован", err)
	}
	groups, found := removeOutbound(n, *name)
	if found {
		if f, err := rules.Read(p.Rules(), nil); err == nil {
			if err := rules.Validate(f, n.Names()); err != nil {
				return nil, apperr.Wrap(apperr.Validation, "правила ссылаются на удаляемый выход: сначала измените правила", err)
			}
		}
		n.Normalize()
		if err := n.Validate(); err != nil {
			return nil, apperr.Wrap(apperr.Validation, "node.yaml после удаления не проходит проверку", err)
		}
		if err := node.Save(p.Node(), n); err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать node.yaml", err)
		}
		res.RemovedGroups = append(res.RemovedGroups, groups...)
		res.Changed = true
	}

	unit := paths.LinkUnit(*name)
	enOut, _ := system.Systemctl("is-enabled", unit)
	if strings.TrimSpace(string(enOut)) == "enabled" || system.IsActive(unit) {
		if out, err := system.Systemctl("disable", "--now", unit); err != nil {
			_ = restoreFile(p.Node(), oldNode, 0o640)
			return nil, apperr.New(apperr.Internal, "не удалось остановить "+unit).WithDetail(system.Tail(out))
		}
		res.Changed = true
	}
	if err := os.Remove(linkEnvPath(ctx, *name)); err == nil {
		res.Changed = true
	}
	if env != nil {
		ctx.dropKnownHost(*name, env)
	}
	return res, nil
}

// dropKnownHost убирает ключ сервера, если им больше не пользуется ни одна ссылка.
func (c *Context) dropKnownHost(removed string, env *linkEnv) {
	pattern := sshkeys.HostPattern(env.Host, env.Port)
	for _, other := range linkEnvNames(c) {
		if other == removed {
			continue
		}
		if l, err := readLinkEnv(c, other); err == nil && sshkeys.HostPattern(l.Host, l.Port) == pattern {
			return
		}
	}
	cur, err := readOrEmpty(c.Paths.KnownHosts())
	if err != nil {
		return
	}
	if out, changed := sshkeys.RemoveKnownHost(cur, pattern); changed {
		_ = fsutil.WriteFileAtomic(c.Paths.KnownHosts(), out, 0o640, paths.ServiceUser)
	}
}
