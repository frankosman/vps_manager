// Package apply применяет правила: рендер → mihomo -t → атомарная замена конфига → reload,
// с откатом на прежний конфиг и историей применённых наборов.
package apply

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/system"
)

// DefaultPortWait — сколько ждём, пока mihomo после reload поднимет SOCKS-порт.
const DefaultPortWait = 5 * time.Second

type Config struct {
	OutPath    string // куда писать конфиг mihomo
	CoreBin    string // mihomo для `mihomo -t`; пусто — без проверки
	HistoryDir string // пусто — история не ведётся
	Group      string // группа файла конфига (если мы root и она есть)
	FileMode   os.FileMode
	Getenv     func(string) string

	// Reload перезапускает mihomo; nil — конфиг пишется без перезапуска.
	Reload func() ([]byte, error)
	// WaitPort: после reload ждать, пока n.SocksPort начнёт слушаться.
	WaitPort    bool
	PortTimeout time.Duration

	Now func() time.Time
}

type Result struct {
	Revision     string   `json:"revision"`
	NodeRevision string   `json:"node_revision"`
	Changed      bool     `json:"changed"`
	HistoryID    string   `json:"history_id,omitempty"`
	Warnings     []string `json:"warnings"`
}

// Apply применяет узел и правила. Ошибки типизированы (*apperr.Error).
func Apply(cfg Config, n *node.Node, f *rules.File) (*Result, error) {
	mode := cfg.FileMode
	if mode == 0 {
		mode = 0o640
	}
	cfgYAML, err := render.Render(n, f, render.Options{Getenv: cfg.Getenv})
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "конфиг не собран", err)
	}
	rev, _ := rules.Revision(f)
	nodeRev, _ := n.Revision()
	res := &Result{Revision: rev, NodeRevision: nodeRev, Warnings: []string{}}

	if err := os.MkdirAll(filepath.Dir(cfg.OutPath), 0o750); err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось создать каталог конфига", err)
	}
	// Новый конфиг сначала во временный файл рядом: mihomo -t проверяет его,
	// и только потом он атомарно заменяет рабочий.
	tmpPath, err := writeTemp(cfg.OutPath, cfgYAML, mode)
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось записать временный конфиг", err)
	}
	defer os.Remove(tmpPath)

	if cfg.CoreBin != "" {
		if out, err := CoreCheck(cfg.CoreBin, tmpPath); err != nil {
			return nil, apperr.New(apperr.MihomoCheckFailed, "mihomo -t не прошёл, конфиг не заменён").WithDetail(system.Tail(out))
		}
	}

	prev, prevErr := os.ReadFile(cfg.OutPath)
	res.Changed = prevErr != nil || string(prev) != string(cfgYAML)
	fsutil.ChownGroup(tmpPath, cfg.Group)
	if err := os.Rename(tmpPath, cfg.OutPath); err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось заменить конфиг", err)
	}

	if err := reloadAndWait(cfg, n); err != nil {
		return nil, rollback(cfg, n, prev, prevErr, mode, err)
	}

	if cfg.HistoryDir != "" {
		now := time.Now
		if cfg.Now != nil {
			now = cfg.Now
		}
		if id, err := recordHistory(cfg.HistoryDir, f, now()); err != nil {
			res.Warnings = append(res.Warnings, "история не записана: "+err.Error())
		} else {
			res.HistoryID = id
		}
	}
	return res, nil
}

// recordHistory не дублирует запись, если последний применённый набор уже тот же.
func recordHistory(dir string, f *rules.File, now time.Time) (string, error) {
	rev, err := rules.Revision(f)
	if err != nil {
		return "", err
	}
	if list, _ := ListHistory(dir); len(list) > 0 && list[0].Revision == rev {
		return list[0].ID, nil
	}
	e, err := WriteHistory(dir, f, now)
	return e.ID, err
}

func reloadAndWait(cfg Config, n *node.Node) error {
	if cfg.Reload == nil {
		return nil
	}
	if out, err := cfg.Reload(); err != nil {
		return fmt.Errorf("%w: %s", err, system.Tail(out))
	}
	if cfg.WaitPort {
		if err := waitPort(n.SocksPort, cfg.PortTimeout); err != nil {
			return err
		}
	}
	return nil
}

// rollback возвращает прежний конфиг. Мало вернуть файл: после упавшего `systemctl restart`
// mihomo лежит, поэтому прежний конфиг надо ещё и перезагрузить.
func rollback(cfg Config, n *node.Node, prev []byte, prevErr error, mode os.FileMode, cause error) error {
	if prevErr != nil {
		_ = os.Remove(cfg.OutPath)
		return apperr.New(apperr.ReloadFailedDown, "reload упал, нового конфига нет, прежнего не было — mihomo может быть остановлен").WithDetail(cause.Error())
	}
	if err := writeAtomic(cfg.OutPath, prev, mode, cfg.Group); err != nil {
		return apperr.New(apperr.ReloadFailedDown, "reload упал, и вернуть прежний конфиг не удалось — mihomo может быть остановлен").WithDetail(cause.Error() + "; " + err.Error())
	}
	if err := reloadAndWait(cfg, n); err != nil {
		return apperr.New(apperr.ReloadFailedDown, "reload упал; прежний конфиг возвращён, но его reload тоже упал — mihomo может быть остановлен").WithDetail(cause.Error() + "; " + err.Error())
	}
	return apperr.New(apperr.ReloadFailedRolledBack, "reload упал, прежний конфиг возвращён и перезагружен").WithDetail(cause.Error())
}

func waitPort(port int, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = DefaultPortWait
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("после reload порт %d не слушается за %s", port, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// CoreCheck запускает `mihomo -t` в пустом временном каталоге: проверка не должна
// оставлять следов рядом с рабочим конфигом.
func CoreCheck(bin, cfgPath string) ([]byte, error) {
	home, err := os.MkdirTemp("", "rulesd-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	return exec.Command(bin, "-t", "-d", home, "-f", cfgPath).CombinedOutput()
}

// writeTemp пишет data во временный файл рядом с path и возвращает его имя.
func writeTemp(path string, data []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mihomo-*.yaml")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// writeAtomic заменяет path содержимым data, чтобы mihomo никогда не увидел наполовину записанный конфиг.
func writeAtomic(path string, data []byte, mode os.FileMode, group string) error {
	tmp, err := writeTemp(path, data, mode)
	if err != nil {
		return err
	}
	fsutil.ChownGroup(tmp, group)
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
