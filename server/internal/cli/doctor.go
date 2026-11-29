package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/system"
	"github.com/feerichnii/vps_manager/server/internal/units"
)

type check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | err
	Detail string `json:"detail,omitempty"`
}

type doctorResult struct {
	OK     bool    `json:"ok"`
	Checks []check `json:"checks"`
}

func cmdDoctor(ctx *Context, _ []string) (any, error) {
	var cs []check
	add := func(name, status, detail string) { cs = append(cs, check{name, status, detail}) }

	if ctx.Env.euid() == 0 {
		add("root", "ok", "rulesd запущен от root")
	} else {
		add("root", "warn", "rulesd запущен не от root; install/apply потребуют sudo")
	}

	fi, err := os.Stat(ctx.Paths.Etc())
	switch {
	case err != nil:
		add("каталог "+ctx.show(ctx.Paths.Etc()), "err", "нет каталога: узел не установлен")
	case fi.Mode().Perm()&0o007 != 0:
		add("каталог "+ctx.show(ctx.Paths.Etc()), "err", fmt.Sprintf("права %04o: доступно всем, нужно 0750", fi.Mode().Perm()))
	default:
		add("каталог "+ctx.show(ctx.Paths.Etc()), "ok", fmt.Sprintf("права %04o", fi.Mode().Perm()))
	}

	n, err := loadNode(ctx)
	if err != nil {
		add("node.yaml", "err", err.Error())
	} else {
		add("node.yaml", "ok", fmt.Sprintf("роль %s, выходов: %d", n.Role, len(n.Outbounds)))
		if f, err := readRules(ctx, n); err != nil {
			add("rules.yaml", "err", err.Error())
		} else {
			add("rules.yaml", "ok", fmt.Sprintf("правил: %d", len(f.Rules)))
		}
	}

	if _, err := os.Lstat(ctx.Paths.Current()); err == nil {
		installChecks(ctx, add)
	}

	res := doctorResult{OK: true, Checks: cs}
	for _, c := range cs {
		if c.Status == "err" {
			res.OK = false
		}
	}
	return res, nil
}

// installChecks — проверки установленного узла: бинарь, секреты, юниты и состояние службы.
func installChecks(ctx *Context, add func(name, status, detail string)) {
	if ver := mihomoVersion(ctx.Paths.MihomoBin()); ver != "" {
		add("mihomo", "ok", ver)
	} else {
		add("mihomo", "err", "ядро не запускается: "+ctx.show(ctx.Paths.MihomoBin()))
	}
	if fi, err := os.Stat(ctx.Paths.Env()); err != nil {
		add("env", "err", "нет "+ctx.show(ctx.Paths.Env()))
	} else if fi.Mode().Perm()&0o007 != 0 {
		add("env", "err", fmt.Sprintf("права %04o: секреты доступны всем, нужно 0640", fi.Mode().Perm()))
	} else {
		add("env", "ok", fmt.Sprintf("права %04o", fi.Mode().Perm()))
	}
	for _, name := range []string{units.MihomoName} {
		if _, err := os.Stat(filepath.Join(ctx.Paths.Systemd(), name)); err != nil {
			add("юнит "+name, "err", "файл юнита отсутствует")
		}
	}
	if system.IsActive(paths.MihomoUnit) {
		add("служба "+paths.MihomoUnit, "ok", "active")
	} else {
		add("служба "+paths.MihomoUnit, "err", "не запущена")
	}
}
