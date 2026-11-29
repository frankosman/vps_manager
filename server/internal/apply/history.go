package apply

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

// KeepHistory — сколько применённых наборов правил хранится для отката.
const KeepHistory = 20

const idTimeLayout = "20060102T150405.000Z"

// ID записи истории: время применения (UTC) и первые 12 hex ревизии.
var idRE = regexp.MustCompile(`^\d{8}T\d{6}\.\d{3}Z-[0-9a-f]{12}$`)

type Entry struct {
	ID       string    `json:"id"`
	Revision string    `json:"revision"`
	At       time.Time `json:"at"`
	Default  string    `json:"default"`
	Rules    int       `json:"rules"`
}

func shortRev(rev string) string {
	return strings.TrimPrefix(rev, "sha256:")[:12]
}

// WriteHistory сохраняет применённый набор правил и подчищает старые записи.
func WriteHistory(dir string, f *rules.File, now time.Time) (Entry, error) {
	rev, err := rules.Revision(f)
	if err != nil {
		return Entry{}, err
	}
	data, err := rules.Marshal(f, nil)
	if err != nil {
		return Entry{}, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Entry{}, err
	}
	fsutil.ChownGroup(dir, paths.ServiceUser)
	now = now.UTC()
	id := now.Format(idTimeLayout) + "-" + shortRev(rev)
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, id+".yaml"), data, 0o640, paths.ServiceUser); err != nil {
		return Entry{}, err
	}
	prune(dir, KeepHistory)
	return Entry{ID: id, Revision: rev, At: now.Truncate(time.Millisecond), Default: f.Default, Rules: len(f.Rules)}, nil
}

func prune(dir string, keep int) {
	ids := listIDs(dir)
	for i := keep; i < len(ids); i++ {
		_ = os.Remove(filepath.Join(dir, ids[i]+".yaml"))
	}
}

// listIDs — идентификаторы записей, новые первыми.
func listIDs(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range ents {
		name := strings.TrimSuffix(e.Name(), ".yaml")
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") && idRE.MatchString(name) {
			ids = append(ids, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids
}

// ListHistory возвращает записи, новые первыми. Повреждённые файлы пропускаются.
func ListHistory(dir string) ([]Entry, error) {
	var out []Entry
	for _, id := range listIDs(dir) {
		if _, e, err := ReadHistory(dir, id); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// ReadHistory читает запись по ID. Выходы не сверяются с node.yaml: они могли исчезнуть
// после применения (проверит тот, кто вернёт набор в работу).
func ReadHistory(dir, id string) (*rules.File, Entry, error) {
	if !idRE.MatchString(id) {
		return nil, Entry{}, fmt.Errorf("неверный id %q", id)
	}
	data, err := os.ReadFile(filepath.Join(dir, id+".yaml"))
	if err != nil {
		return nil, Entry{}, err
	}
	f, err := rules.Parse(data, "", nil)
	if err != nil {
		return nil, Entry{}, err
	}
	rev, err := rules.Revision(f)
	if err != nil {
		return nil, Entry{}, err
	}
	at, err := time.Parse(idTimeLayout, strings.SplitN(id, "-", 2)[0])
	if err != nil {
		return nil, Entry{}, err
	}
	return f, Entry{ID: id, Revision: rev, At: at, Default: f.Default, Rules: len(f.Rules)}, nil
}

// FindByRevision ищет в истории набор с такой ревизией (самый свежий).
func FindByRevision(dir, rev string) (*rules.File, bool) {
	if !strings.HasPrefix(rev, "sha256:") || len(rev) < len("sha256:")+12 {
		return nil, false
	}
	short := shortRev(rev)
	for _, id := range listIDs(dir) {
		if !strings.HasSuffix(id, "-"+short) {
			continue
		}
		f, e, err := ReadHistory(dir, id)
		if err == nil && e.Revision == rev {
			return f, true
		}
	}
	return nil, false
}
