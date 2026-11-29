package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/envfile"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/system"
	"github.com/feerichnii/vps_manager/server/internal/units"
)

// keepReleases — сколько каталогов releases/ хранить (включая текущий).
const keepReleases = 3

type step struct {
	Name    string `json:"name"`
	Changed bool   `json:"changed"`
	Detail  string `json:"detail,omitempty"`
}

type installResult struct {
	Role    rules.Role `json:"role"`
	Release string     `json:"release"`
	Changed bool       `json:"changed"`
	Steps   []step     `json:"steps"`
}

type steps struct{ list []step }

func (s *steps) add(name string, changed bool, detail string) {
	s.list = append(s.list, step{name, changed, detail})
}

func (s *steps) changed() bool {
	for _, x := range s.list {
		if x.Changed {
			return true
		}
	}
	return false
}

// chownEnabled — менять владельцев можно только на настоящем сервере от root.
func (c *Context) chownEnabled() bool { return c.Paths.Root == "" && c.Env.euid() == 0 }

// ensureDir создаёт каталог с правами и владельцем; changed — если что-то пришлось менять.
func (c *Context) ensureDir(path string, mode os.FileMode, owner, group string) (bool, error) {
	changed := false
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(path, mode); err != nil {
			return false, apperr.Wrap(apperr.Permission, "не удалось создать "+c.show(path), err)
		}
		changed = true
		fi, err = os.Stat(path)
		if err != nil {
			return false, apperr.Wrap(apperr.Internal, "stat "+c.show(path), err)
		}
	case err != nil:
		return false, apperr.Wrap(apperr.Permission, "stat "+c.show(path), err)
	case !fi.IsDir():
		return false, apperr.Newf(apperr.Validation, "%s существует и не каталог", c.show(path))
	}
	if fi.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return false, apperr.Wrap(apperr.Permission, "chmod "+c.show(path), err)
		}
		changed = true
	}
	if c.chownEnabled() {
		ch, err := chownIfNeeded(path, fi, owner, group)
		if err != nil {
			return false, err
		}
		changed = changed || ch
	}
	return changed, nil
}

func lookupIDs(owner, group string) (uid, gid int, err error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, 0, err
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(g.Gid)
	return uid, gid, nil
}

func chownIfNeeded(path string, fi os.FileInfo, owner, group string) (bool, error) {
	uid, gid, err := lookupIDs(owner, group)
	if err != nil {
		return false, apperr.Wrap(apperr.Internal, "не найден пользователь или группа "+owner+":"+group, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
		return false, nil
	}
	if err := os.Lchown(path, uid, gid); err != nil {
		return false, apperr.Wrap(apperr.Permission, "chown "+path, err)
	}
	return true, nil
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// installFile копирует src в dst (через временный файл и rename); changed — если содержимое или права отличались.
func installFile(src, dst string, mode os.FileMode) (bool, error) {
	want, err := fileSHA(src)
	if err != nil {
		return false, err
	}
	if have, err := fileSHA(dst); err == nil && have == want {
		if fi, err := os.Stat(dst); err == nil && fi.Mode().Perm() == mode {
			return false, nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), dst)
}

// replaceSymlink атомарно направляет link на target; changed — если раньше он указывал не туда.
func replaceSymlink(link, target string) (bool, error) {
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return false, nil
	}
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

func writeIfChanged(path string, data []byte, mode os.FileMode) (bool, error) {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() == mode {
			return false, nil
		}
	}
	return true, fsutil.WriteFileAtomic(path, data, mode, "")
}

var releaseSafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

type installFlags struct {
	role       rules.Role
	releaseDir string
	socksPort  int
}

func parseInstallFlags(args []string) (*installFlags, error) {
	fs := newFlags("install")
	role := fs.String("role", "", "ingress или egress")
	dir := fs.String("release-dir", "", "каталог с бинарями rulesd и mihomo")
	port := fs.Int("socks-port", 0, "SOCKS5-порт узла (по умолчанию 1080), только для нового node.yaml")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *role == "" || *dir == "" {
		return nil, usageError{"install --role ingress|egress --release-dir DIR [--socks-port N]"}
	}
	r := rules.Role(*role)
	if r != rules.RoleIngress && r != rules.RoleEgress {
		return nil, apperr.Newf(apperr.Validation, "неизвестная роль %q: нужна ingress или egress", *role)
	}
	return &installFlags{role: r, releaseDir: *dir, socksPort: *port}, nil
}

// checkRelease проверяет каталог релиза и возвращает имя релиза.
func (c *Context) checkRelease(dir string) (string, error) {
	rulesdBin := filepath.Join(dir, "rulesd")
	mihomoBin := filepath.Join(dir, "mihomo")
	for _, b := range []string{rulesdBin, mihomoBin} {
		fi, err := os.Stat(b)
		if err != nil || fi.IsDir() {
			return "", apperr.Newf(apperr.Validation, "в --release-dir нет файла %s", filepath.Base(b))
		}
	}
	out, err := system.Run(rulesdBin, "version", "--json")
	if err != nil {
		return "", apperr.New(apperr.Validation, "rulesd из --release-dir не запускается").WithDetail(system.Tail(out))
	}
	var v versionResult
	if err := json.Unmarshal(out, &v); err != nil {
		return "", apperr.New(apperr.Validation, "rulesd из --release-dir вернул не JSON").WithDetail(system.Tail(out))
	}
	if v.API != APIVersion {
		return "", apperr.Newf(apperr.APIMismatch, "rulesd из --release-dir говорит api %d, ожидался %d", v.API, APIVersion)
	}
	mv := mihomoVersion(mihomoBin)
	if mv == "" {
		return "", apperr.New(apperr.Validation, "mihomo из --release-dir не запускается (`mihomo -v`): проверьте архитектуру")
	}
	name := releaseSafe.ReplaceAllString(v.Rulesd+"_"+mv, "-")
	return name, nil
}

func (c *Context) portBusy(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func cmdInstall(ctx *Context, args []string) (any, error) {
	fl, err := parseInstallFlags(args)
	if err != nil {
		return nil, err
	}
	if ctx.Paths.Root == "" && ctx.Env.euid() != 0 {
		return nil, apperr.New(apperr.Permission, "install нужно запускать от root (sudo)")
	}
	p := ctx.Paths
	st := &steps{}

	// 1. проверки до любых изменений
	release, err := ctx.checkRelease(fl.releaseDir)
	if err != nil {
		return nil, err
	}
	if out, err := system.Run("systemctl", "--version"); err != nil {
		return nil, apperr.New(apperr.Validation, "systemd недоступен (systemctl --version)").WithDetail(system.Tail(out))
	}

	var existing *node.Node
	if n, err := node.Read(p.Node()); err == nil {
		existing = n
		if n.Role != fl.role {
			return nil, apperr.Newf(apperr.Validation, "узел уже установлен с ролью %s, а запрошена %s", n.Role, fl.role)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, apperr.Wrap(apperr.Validation, "node.yaml не проходит проверку", err)
	}
	port := fl.socksPort
	if existing != nil {
		port = existing.SocksPort
	} else if port == 0 {
		port = node.DefaultSocksPort
	}
	if !ctx.Env.SkipPortCheck && !system.IsActive(paths.MihomoUnit) && ctx.portBusy(port) {
		return nil, apperr.Newf(apperr.Validation, "порт 127.0.0.1:%d уже занят другой программой", port)
	}
	st.add("preflight", false, "release "+release)

	// 2. пользователь
	if _, err := system.Run("id", "-u", paths.ServiceUser); err != nil {
		out, err := system.Run("useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", paths.DefaultVar, "--shell", "/usr/sbin/nologin", paths.ServiceUser)
		if err != nil {
			return nil, apperr.New(apperr.Internal, "не удалось создать пользователя "+paths.ServiceUser).WithDetail(system.Tail(out))
		}
		st.add("user", true, "создан "+paths.ServiceUser)
	} else {
		st.add("user", false, "")
	}

	// 3. каталоги
	dirChanged := false
	dirs := []struct {
		path        string
		mode        os.FileMode
		owner, grp  string
		ingressOnly bool
	}{
		{p.Etc(), 0o750, "root", paths.ServiceUser, false},
		{p.History(), 0o750, "root", paths.ServiceUser, false},
		{p.Links(), 0o750, "root", paths.ServiceUser, false},
		{p.Lib(), 0o755, "root", "root", false},
		{p.Releases(), 0o755, "root", "root", false},
		{p.Var(), 0o700, paths.ServiceUser, paths.ServiceUser, false},
		{p.SSHDir(), 0o700, paths.ServiceUser, paths.ServiceUser, true},
		{p.Systemd(), 0o755, "root", "root", false},
	}
	for _, d := range dirs {
		if d.ingressOnly && fl.role != rules.RoleIngress {
			continue
		}
		ch, err := ctx.ensureDir(d.path, d.mode, d.owner, d.grp)
		if err != nil {
			return nil, err
		}
		dirChanged = dirChanged || ch
	}
	st.add("directories", dirChanged, "")

	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	// 4. env
	ch, err := ensureEnv(ctx)
	if err != nil {
		return nil, err
	}
	st.add("env", ch, "")

	// 5. node.yaml и rules.yaml
	n := existing
	if n == nil {
		n = node.FromLegacy(fl.role, port, "")
		if fl.role == rules.RoleIngress {
			n.Outbounds = []node.Outbound{}
		}
		if err := n.Validate(); err != nil {
			return nil, apperr.Wrap(apperr.Validation, "node.yaml не проходит проверку", err)
		}
		if err := node.Save(p.Node(), n); err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать node.yaml", err)
		}
		st.add("node", true, "создан node.yaml")
	} else {
		st.add("node", false, "")
	}
	_, rulesErr := os.Stat(p.Rules())
	if _, err := rules.Load(p.Rules(), fl.role, n.Names(), n.DefaultOutbound()); err != nil {
		return nil, apperr.Wrap(apperr.Validation, "rules.yaml не проходит проверку", err)
	}
	st.add("rules", rulesErr != nil, "")

	// 6. юниты
	unitsChanged := false
	toWrite := map[string][]byte{units.MihomoName: units.Mihomo}
	if fl.role == rules.RoleIngress {
		toWrite[units.LinkName] = units.Link
	}
	names := make([]string, 0, len(toWrite))
	for k := range toWrite {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		ch, err := writeIfChanged(filepath.Join(p.Systemd(), name), toWrite[name], 0o644)
		if err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось записать юнит "+name, err)
		}
		unitsChanged = unitsChanged || ch
	}
	if unitsChanged {
		if out, err := system.Systemctl("daemon-reload"); err != nil {
			return nil, apperr.New(apperr.Internal, "systemctl daemon-reload не удался").WithDetail(system.Tail(out))
		}
	}
	st.add("units", unitsChanged, "")

	// 7. бинари релиза и переключение current
	relDir := filepath.Join(p.Releases(), release)
	relChanged := false
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось создать каталог релиза", err)
	}
	for _, b := range []string{"rulesd", "mihomo"} {
		ch, err := installFile(filepath.Join(fl.releaseDir, b), filepath.Join(relDir, b), 0o755)
		if err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось установить "+b, err)
		}
		relChanged = relChanged || ch
	}
	prev, _ := os.Readlink(p.Current())
	switched, err := replaceSymlink(p.Current(), relDir)
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось переключить current", err)
	}
	if err := os.MkdirAll(filepath.Dir(p.BinLink()), 0o755); err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось создать каталог для rulesd", err)
	}
	binLinked, err := replaceSymlink(p.BinLink(), filepath.Join(p.Current(), "rulesd"))
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось поставить "+ctx.show(p.BinLink()), err)
	}
	st.add("release", relChanged || switched || binLinked, release)

	// 8. применение конфигурации и запуск
	needApply := relChanged || switched || unitsChanged || ctx.applyPending(n)
	if needApply {
		if _, err := applyLocked(ctx); err != nil {
			if prev != "" && switched {
				_, _ = replaceSymlink(p.Current(), prev)
				_, _ = system.Systemctl("restart", paths.MihomoUnit)
			}
			return nil, err
		}
	}
	st.add("apply", needApply, "")

	enabled := false
	if out, _ := system.Systemctl("is-enabled", paths.MihomoUnit); strings.TrimSpace(string(out)) == "enabled" {
		enabled = true
	}
	if out, err := system.Systemctl("enable", "--now", paths.MihomoUnit); err != nil {
		return nil, apperr.New(apperr.Internal, "systemctl enable --now не удался").WithDetail(system.Tail(out))
	}
	st.add("enable", !enabled, "")

	if switched {
		ctx.pruneReleases(relDir)
	}
	return installResult{Role: fl.role, Release: release, Changed: st.changed(), Steps: st.list}, nil
}

// applyPending — mihomo.yaml отсутствует или собран из других правил/узла.
func (c *Context) applyPending(n *node.Node) bool {
	cfg, err := os.ReadFile(c.Paths.Mihomo())
	if err != nil {
		return true
	}
	f, err := readRules(c, n)
	if err != nil {
		return true
	}
	gotRules, gotNode := render.Revisions(cfg)
	wantRules, err := rules.Revision(f)
	if err != nil {
		return true
	}
	wantNode, err := n.Revision()
	if err != nil {
		return true
	}
	return gotRules != wantRules || gotNode != wantNode
}

func (c *Context) pruneReleases(current string) {
	entries, err := os.ReadDir(c.Paths.Releases())
	if err != nil {
		return
	}
	type rel struct {
		path string
		mod  time.Time
	}
	var old []rel
	for _, e := range entries {
		full := filepath.Join(c.Paths.Releases(), e.Name())
		if !e.IsDir() || full == current {
			continue
		}
		if fi, err := e.Info(); err == nil {
			old = append(old, rel{full, fi.ModTime()})
		}
	}
	sort.Slice(old, func(i, j int) bool { return old[i].mod.After(old[j].mod) })
	for i := keepReleases - 1; i < len(old); i++ {
		_ = os.RemoveAll(old[i].path)
	}
}

// ensureEnv создаёт /etc/selfvpn/env с секретом контроллера или дописывает его, если секрета нет.
func ensureEnv(ctx *Context) (bool, error) {
	path := ctx.Paths.Env()
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, apperr.Wrap(apperr.Permission, "не удалось прочитать env", err)
	}
	if envfile.Parse(string(cur))["MIHOMO_SECRET"] != "" {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0o640 {
			_ = os.Chmod(path, 0o640)
		}
		return false, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return false, apperr.Wrap(apperr.Internal, "нет источника случайных чисел", err)
	}
	data := cur
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	data = append(data, []byte("MIHOMO_SECRET="+hex.EncodeToString(buf)+"\n")...)
	if err := fsutil.WriteFileAtomic(path, data, 0o640, paths.ServiceUser); err != nil {
		return false, apperr.Wrap(apperr.Permission, "не удалось записать env", err)
	}
	ctx.envFile = nil
	return true, nil
}
