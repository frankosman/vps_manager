package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/system"
	"github.com/feerichnii/vps_manager/server/internal/units"
)

type uninstallResult struct {
	Purged  bool   `json:"purged"`
	Changed bool   `json:"changed"`
	Steps   []step `json:"steps"`
}

func removeIfExists(path string) (bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, os.RemoveAll(path)
}

// cmdUninstall останавливает службы и убирает программу. Конфигурация, ключи и пользователи
// остаются, если не указан --purge. Повторный запуск ничего не ломает.
func cmdUninstall(ctx *Context, args []string) (any, error) {
	fs := newFlags("uninstall")
	purge := fs.Bool("purge", false, "удалить также /etc/selfvpn, /var/lib/selfvpn и пользователей")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return nil, usageError{"uninstall [--purge]"}
	}
	if ctx.Paths.Root == "" && ctx.Env.euid() != 0 {
		return nil, apperr.New(apperr.Permission, "uninstall нужно запускать от root (sudo)")
	}
	p := ctx.Paths
	st := &steps{}

	// ссылки (ingress): имена берём из links/*.env
	var linkUnits []string
	if entries, err := os.ReadDir(p.Links()); err == nil {
		for _, e := range entries {
			if name, ok := strings.CutSuffix(e.Name(), ".env"); ok {
				linkUnits = append(linkUnits, paths.LinkUnitPrefix+name+".service")
			}
		}
	}
	stopped := false
	for _, u := range append(linkUnits, paths.MihomoUnit) {
		out, _ := system.Systemctl("is-enabled", u)
		wasEnabled := strings.TrimSpace(string(out)) == "enabled"
		if wasEnabled || system.IsActive(u) {
			if out, err := system.Systemctl("disable", "--now", u); err != nil {
				return nil, apperr.New(apperr.Internal, "не удалось остановить "+u).WithDetail(system.Tail(out))
			}
			stopped = true
		}
	}
	st.add("services", stopped, "")

	unitsRemoved := false
	for _, name := range []string{units.MihomoName, units.LinkName} {
		ch, err := removeIfExists(filepath.Join(p.Systemd(), name))
		if err != nil {
			return nil, apperr.Wrap(apperr.Permission, "не удалось удалить юнит "+name, err)
		}
		unitsRemoved = unitsRemoved || ch
	}
	if unitsRemoved {
		_, _ = system.Systemctl("daemon-reload")
	}
	st.add("units", unitsRemoved, "")

	binRemoved := false
	if target, err := os.Readlink(p.BinLink()); err == nil && target == filepath.Join(p.Current(), "rulesd") {
		_ = os.Remove(p.BinLink())
		binRemoved = true
	}
	libRemoved, err := removeIfExists(p.Lib())
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось удалить "+ctx.show(p.Lib()), err)
	}
	st.add("release", binRemoved || libRemoved, "")

	if *purge {
		var removed bool
		for _, d := range []string{p.Etc(), p.Var()} {
			ch, err := removeIfExists(d)
			if err != nil {
				return nil, apperr.Wrap(apperr.Permission, "не удалось удалить "+ctx.show(d), err)
			}
			removed = removed || ch
		}
		st.add("data", removed, "")
		usersRemoved := false
		if ctx.Paths.Root == "" {
			for _, u := range []string{paths.ServiceUser, paths.LinkUser} {
				if _, err := system.Run("id", "-u", u); err == nil {
					if out, err := system.Run("userdel", u); err != nil {
						return nil, apperr.New(apperr.Internal, "не удалось удалить пользователя "+u).WithDetail(system.Tail(out))
					}
					usersRemoved = true
				}
			}
		}
		st.add("users", usersRemoved, "")
	}
	return uninstallResult{Purged: *purge, Changed: st.changed(), Steps: st.list}, nil
}
