package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/sshkeys"
	"github.com/feerichnii/vps_manager/server/internal/system"
)

func dispatchLink(ctx *Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, usageError{"link: нужна подкоманда (keygen, authorize, revoke, add, remove)"}
	}
	switch args[0] {
	case "keygen":
		return cmdLinkKeygen(ctx, args[1:])
	case "authorize":
		return cmdLinkAuthorize(ctx, args[1:])
	case "revoke":
		return cmdLinkRevoke(ctx, args[1:])
	case "add":
		return cmdLinkAdd(ctx, args[1:])
	case "remove":
		return cmdLinkRemove(ctx, args[1:])
	}
	return nil, usageError{fmt.Sprintf("link: неизвестная подкоманда %q", args[0])}
}

// requireRole загружает node.yaml и проверяет роль.
func requireRole(ctx *Context, want rules.Role, cmd string) (*node.Node, error) {
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	if n.Role != want {
		return nil, apperr.Newf(apperr.Validation, "%s выполняется на узле с ролью %s, а этот узел — %s", cmd, want, n.Role)
	}
	return n, nil
}

// runAsService запускает программу от имени пользователя selfvpn (на настоящем сервере).
func (c *Context) runAsService(name string, args ...string) ([]byte, error) {
	if c.Paths.Root == "" && c.Env.euid() == 0 {
		return system.RunAs(paths.ServiceUser, name, args...)
	}
	return system.Run(name, args...)
}

// chownUser отдаёт файл пользователю и его группе (только на настоящем сервере от root).
func (c *Context) chownUser(path, user string) error {
	if !c.chownEnabled() {
		return nil
	}
	uid, gid, err := lookupIDs(user, user)
	if err != nil {
		return apperr.Wrap(apperr.Internal, "не найден пользователь "+user, err)
	}
	if err := os.Lchown(path, uid, gid); err != nil {
		return apperr.Wrap(apperr.Permission, "chown "+c.show(path), err)
	}
	return nil
}

type keygenResult struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	Created     bool   `json:"created"`
}

// cmdLinkKeygen создаёт ключ ссылок ingress (если его ещё нет) и возвращает публичную часть.
func cmdLinkKeygen(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"link keygen"}
	}
	if _, err := requireRole(ctx, rules.RoleIngress, "link keygen"); err != nil {
		return nil, err
	}
	if _, err := os.Stat(ctx.Paths.SSHDir()); err != nil {
		return nil, apperr.Newf(apperr.NotInstalled, "нет %s: выполните install", ctx.show(ctx.Paths.SSHDir()))
	}
	key := ctx.Paths.LinkKey()
	created := false
	if _, err := os.Stat(key); errors.Is(err, os.ErrNotExist) {
		if out, err := ctx.runAsService("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "selfvpn-link", "-f", key); err != nil {
			return nil, apperr.New(apperr.Internal, "ssh-keygen не создал ключ").WithDetail(system.Tail(out))
		}
		created = true
	} else if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "stat "+ctx.show(key), err)
	}
	pub, err := os.ReadFile(key + ".pub")
	if errors.Is(err, os.ErrNotExist) {
		out, rerr := ctx.runAsService("ssh-keygen", "-y", "-f", key)
		if rerr != nil {
			return nil, apperr.New(apperr.Internal, "не удалось восстановить публичный ключ").WithDetail(system.Tail(out))
		}
		pub = out
		if err := fsutil.WriteFileAtomic(key+".pub", append([]byte(strings.TrimSpace(string(pub))), '\n'), 0o644, ""); err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать .pub", err)
		}
	} else if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось прочитать .pub", err)
	}
	parsed, err := sshkeys.ParsePublicKey(string(pub))
	if err != nil {
		return nil, apperr.Wrap(apperr.Internal, "публичный ключ повреждён", err)
	}
	return keygenResult{PublicKey: parsed, Fingerprint: sshkeys.Fingerprint(parsed), Created: created}, nil
}

// ensureUser создаёт системного пользователя без пароля и оболочки, если его ещё нет.
func ensureUser(user, home string) (bool, error) {
	if _, err := system.Run("id", "-u", user); err == nil {
		return false, nil
	}
	out, err := system.Run("useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", home, "--shell", "/usr/sbin/nologin", user)
	if err != nil {
		return false, apperr.New(apperr.Internal, "не удалось создать пользователя "+user).WithDetail(system.Tail(out))
	}
	// Заблокированная учётная запись («!») не пускает по ключу при UsePAM no; «*» — вход только по ключу.
	if out, err := system.Run("usermod", "-p", "*", user); err != nil {
		return true, apperr.New(apperr.Internal, "не удалось подготовить пользователя "+user).WithDetail(system.Tail(out))
	}
	return true, nil
}

type authorizeResult struct {
	Name           string `json:"name"`
	User           string `json:"user"`
	SocksPort      int    `json:"socks_port"`
	Fingerprint    string `json:"fingerprint"`
	HostKey        string `json:"host_key,omitempty"`
	HostKeyFinger  string `json:"host_key_fingerprint,omitempty"`
	Changed        bool   `json:"changed"`
	AuthorizedLine string `json:"authorized_line"`
}

// cmdLinkAuthorize разрешает ключу ingress пробрасывать порт на SOCKS egress — и только его.
func cmdLinkAuthorize(ctx *Context, args []string) (any, error) {
	fs := newFlags("link authorize")
	name := fs.String("name", "", "имя ссылки (то же, что в link add на ingress)")
	pubArg := fs.String("public-key", "", "публичный ключ ssh-ed25519")
	pubFile := fs.String("public-key-file", "", "файл с публичным ключом")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" || (*pubArg == "") == (*pubFile == "") {
		return nil, usageError{"link authorize --name N (--public-key KEY | --public-key-file F)"}
	}
	if !sshkeys.ValidName(*name) {
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя ссылки %q", *name)
	}
	raw := *pubArg
	if *pubFile != "" {
		b, err := os.ReadFile(*pubFile)
		if err != nil {
			return nil, apperr.Wrap(apperr.Validation, "не удалось прочитать --public-key-file", err)
		}
		raw = string(b)
	}
	key, err := sshkeys.ParsePublicKey(raw)
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "публичный ключ не принят", err)
	}
	n, err := requireRole(ctx, rules.RoleEgress, "link authorize")
	if err != nil {
		return nil, err
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	p := ctx.Paths
	user := paths.LinkUser
	created, err := ensureUser(user, paths.DefaultLinkHome)
	if err != nil {
		return nil, err
	}
	changed := created
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{p.LinkHome(), 0o750}, {p.LinkSSHDir(), 0o700}} {
		ch, err := ctx.ensureDir(d.path, d.mode, user, user)
		if err != nil {
			return nil, err
		}
		changed = changed || ch
	}

	cur, err := os.ReadFile(p.AuthorizedKeys())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, apperr.Wrap(apperr.Permission, "не удалось прочитать authorized_keys", err)
	}
	line := sshkeys.AuthorizedLine(*name, key, n.SocksPort)
	out, lineChanged := sshkeys.UpsertAuthorized(cur, *name, line)
	if lineChanged {
		if err := fsutil.WriteFileAtomic(p.AuthorizedKeys(), out, 0o600, ""); err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать authorized_keys", err)
		}
		changed = true
	}
	if err := ctx.chownUser(p.AuthorizedKeys(), user); err != nil {
		return nil, err
	}

	res := authorizeResult{
		Name: *name, User: user, SocksPort: n.SocksPort,
		Fingerprint: sshkeys.Fingerprint(key), Changed: changed, AuthorizedLine: line,
	}
	if hk, err := os.ReadFile(p.HostKeyPub()); err == nil {
		if parsed, err := sshkeys.ParseHostKey(string(hk)); err == nil {
			res.HostKey = parsed
			res.HostKeyFinger = sshkeys.Fingerprint(parsed)
		}
	}
	return res, nil
}

type revokeResult struct {
	Name            string `json:"name"`
	Changed         bool   `json:"changed"`
	SessionsDropped bool   `json:"sessions_dropped"`
}

// cmdLinkRevoke убирает доступ ключа и обрывает уже открытые проброшенные сеансы.
func cmdLinkRevoke(ctx *Context, args []string) (any, error) {
	fs := newFlags("link revoke")
	name := fs.String("name", "", "имя ссылки")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" {
		return nil, usageError{"link revoke --name N"}
	}
	if !sshkeys.ValidName(*name) {
		return nil, apperr.Newf(apperr.Validation, "недопустимое имя ссылки %q", *name)
	}
	if _, err := requireRole(ctx, rules.RoleEgress, "link revoke"); err != nil {
		return nil, err
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	res := revokeResult{Name: *name}
	cur, err := os.ReadFile(ctx.Paths.AuthorizedKeys())
	if errors.Is(err, os.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось прочитать authorized_keys", err)
	}
	out, changed := sshkeys.RemoveAuthorized(cur, *name)
	if !changed {
		return res, nil
	}
	if err := fsutil.WriteFileAtomic(ctx.Paths.AuthorizedKeys(), out, 0o600, ""); err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось записать authorized_keys", err)
	}
	if err := ctx.chownUser(ctx.Paths.AuthorizedKeys(), paths.LinkUser); err != nil {
		return nil, err
	}
	res.Changed = true
	// Открытый сеанс переживает удаление ключа, поэтому обрываем сеансы пользователя ссылок.
	// Остальные ссылки переподключатся сами за несколько секунд.
	if _, err := system.Run("pkill", "-u", paths.LinkUser); err == nil {
		res.SessionsDropped = true
	}
	return res, nil
}

func parsePort(s string) (int, bool) {
	p, err := strconv.Atoi(s)
	return p, err == nil && p >= 1 && p <= 65535
}

func linkEnvNames(ctx *Context) []string {
	entries, err := os.ReadDir(ctx.Paths.Links())
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".env"); ok && sshkeys.ValidName(name) {
			names = append(names, name)
		}
	}
	return names
}

func linkEnvPath(ctx *Context, name string) string {
	return filepath.Join(ctx.Paths.Links(), name+".env")
}
