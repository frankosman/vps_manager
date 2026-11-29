package cli

import (
	"os"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/apply"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/system"
)

// applyConfig собирает настройки apply для установленного узла.
func applyConfig(ctx *Context) (apply.Config, error) {
	if _, err := os.Stat(ctx.Paths.MihomoBin()); err != nil {
		return apply.Config{}, apperr.Newf(apperr.NotInstalled, "нет %s: ядро mihomo не установлено", ctx.show(ctx.Paths.MihomoBin()))
	}
	return apply.Config{
		OutPath:     ctx.Paths.Mihomo(),
		CoreBin:     ctx.Paths.MihomoBin(),
		HistoryDir:  ctx.Paths.History(),
		Group:       paths.ServiceUser,
		FileMode:    0o640,
		Getenv:      ctx.getenv,
		Reload:      func() ([]byte, error) { return system.Systemctl("restart", paths.MihomoUnit) },
		WaitPort:    true,
		PortTimeout: ctx.Env.PortWait,
	}, nil
}

func cmdApply(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"apply не принимает аргументов"}
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return applyLocked(ctx)
}

func applyLocked(ctx *Context) (*apply.Result, error) {
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	f, err := readRules(ctx, n)
	if err != nil {
		return nil, err
	}
	cfg, err := applyConfig(ctx)
	if err != nil {
		return nil, err
	}
	return apply.Apply(cfg, n, f)
}

type historyEntry struct {
	apply.Entry
	Applied bool `json:"applied"` // этот набор сейчас работает в mihomo
}

type historyResult struct {
	Entries []historyEntry `json:"entries"`
}

func cmdHistory(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"history не принимает аргументов"}
	}
	if _, err := loadNode(ctx); err != nil {
		return nil, err
	}
	list, err := apply.ListHistory(ctx.Paths.History())
	if err != nil {
		return nil, apperr.From(err)
	}
	cfg, _ := os.ReadFile(ctx.Paths.Mihomo())
	appliedRev, _ := render.Revisions(cfg)
	res := historyResult{Entries: []historyEntry{}}
	marked := false
	for _, e := range list {
		he := historyEntry{Entry: e}
		if !marked && appliedRev != "" && e.Revision == appliedRev {
			he.Applied, marked = true, true
		}
		res.Entries = append(res.Entries, he)
	}
	return res, nil
}

type rollbackResult struct {
	*apply.Result
	RestoredID string `json:"restored_id"`
}

// cmdRollback возвращает в работу набор правил из истории и применяет его.
// Если применение не удалось, rules.yaml остаётся таким, каким был.
func cmdRollback(ctx *Context, args []string) (any, error) {
	if len(args) != 1 {
		return nil, usageError{"rollback ID"}
	}
	id := args[0]
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	old, err := os.ReadFile(ctx.Paths.Rules())
	if err != nil {
		return nil, apperr.Newf(apperr.NotInstalled, "нет %s: узел не установлен", ctx.show(ctx.Paths.Rules()))
	}
	f, _, err := apply.ReadHistory(ctx.Paths.History(), id)
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "запись истории "+id+" недоступна", err)
	}
	if f.Role != n.Role {
		return nil, apperr.Newf(apperr.Validation, "в записи роль %s, а у узла %s", f.Role, n.Role)
	}
	if err := rules.Validate(f, n.Names()); err != nil {
		return nil, apperr.Wrap(apperr.Validation, "запись истории не подходит к текущему node.yaml", err)
	}
	if err := rules.Save(ctx.Paths.Rules(), f, n.Names()); err != nil {
		return nil, apperr.Wrap(apperr.Internal, "не удалось записать rules.yaml", err)
	}
	res, err := applyLocked(ctx)
	if err != nil {
		_ = restoreRules(ctx, old)
		return nil, err
	}
	return rollbackResult{Result: res, RestoredID: id}, nil
}

func restoreRules(ctx *Context, data []byte) error {
	return fsutil.WriteFileAtomic(ctx.Paths.Rules(), data, 0o640, paths.ServiceUser)
}
