package cli

import (
	"bytes"
	"errors"
	"os"
	"sort"
	"strings"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/envfile"
	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/render"
)

// Секреты узла живут в /etc/selfvpn/env (0640 root:selfvpn). Через CLI можно менять только
// перечисленные здесь имена: MIHOMO_SECRET создаёт install, его не трогаем.
var secretNames = map[string]func(string) error{
	"PROXY_URL": func(v string) error {
		_, err := render.ParseProxyURL(v)
		return err
	},
}

type secretSetResult struct {
	Name    string `json:"name"`
	Changed bool   `json:"changed"`
	// Pending: значение попадёт в mihomo только после apply.
	Pending bool `json:"pending"`
}

type secretStatusResult struct {
	// Set — какие из управляемых имён заданы. Значения не выводятся никогда.
	Set map[string]bool `json:"set"`
}

func dispatchSecret(ctx *Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, usageError{"secret: нужна подкоманда (status, set, unset)"}
	}
	switch args[0] {
	case "status":
		return cmdSecretStatus(ctx, args[1:])
	case "set":
		return cmdSecretSet(ctx, args[1:])
	case "unset":
		return cmdSecretUnset(ctx, args[1:])
	}
	return nil, usageError{"secret: неизвестная подкоманда " + args[0]}
}

func cmdSecretStatus(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"secret status не принимает аргументов"}
	}
	if _, err := loadNode(ctx); err != nil {
		return nil, err
	}
	m, err := envfile.Load(ctx.Paths.Env())
	if err != nil {
		return nil, apperr.Wrap(apperr.Permission, "не удалось прочитать env", err)
	}
	res := secretStatusResult{Set: map[string]bool{}}
	for name := range secretNames {
		res.Set[name] = m[name] != ""
	}
	return res, nil
}

// cmdSecretSet: значение берётся только из файла (--file), чтобы не светиться в ps и истории shell.
// Файл удаляется после чтения: приложение кладёт его во временный каталог только для этого вызова.
func cmdSecretSet(ctx *Context, args []string) (any, error) {
	fs := newFlags("secret set")
	name := fs.String("name", "", "имя переменной (PROXY_URL)")
	file := fs.String("file", "", "файл со значением; удаляется после чтения")
	keep := fs.Bool("keep-file", false, "не удалять --file (для ручного запуска)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" || *file == "" {
		return nil, usageError{"secret set --name NAME --file F"}
	}
	validate, ok := secretNames[*name]
	if !ok {
		return nil, apperr.Newf(apperr.Validation, "переменную %q нельзя менять через secret (можно: %s)", *name, strings.Join(secretList(), ", "))
	}
	raw, err := os.ReadFile(*file)
	if !*keep {
		_ = os.Remove(*file)
	}
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "не удалось прочитать --file", err)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return nil, apperr.New(apperr.Validation, "пустое значение: для удаления используйте secret unset")
	}
	// Формат systemd EnvironmentFile: без пробелов, кавычек, обратных слэшей и переводов строки
	// значение читается одинаково и нами, и systemd. В URL такие символы и так кодируются через %.
	if strings.ContainsAny(value, " \t\r\n\"'\\") {
		return nil, apperr.New(apperr.Validation, "значение содержит пробел, кавычку, обратный слэш или перевод строки")
	}
	if err := validate(value); err != nil {
		// Текст ошибки ParseProxyURL не содержит самого URL (в нём пароль).
		return nil, apperr.Wrap(apperr.Validation, *name+" не принят", err)
	}
	if _, err := loadNode(ctx); err != nil {
		return nil, err
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	changed, err := ctx.writeEnvVar(*name, value)
	if err != nil {
		return nil, err
	}
	return secretSetResult{Name: *name, Changed: changed, Pending: changed}, nil
}

func cmdSecretUnset(ctx *Context, args []string) (any, error) {
	fs := newFlags("secret unset")
	name := fs.String("name", "", "имя переменной (PROXY_URL)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" {
		return nil, usageError{"secret unset --name NAME"}
	}
	if _, ok := secretNames[*name]; !ok {
		return nil, apperr.Newf(apperr.Validation, "переменную %q нельзя менять через secret (можно: %s)", *name, strings.Join(secretList(), ", "))
	}
	if _, err := loadNode(ctx); err != nil {
		return nil, err
	}
	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	changed, err := ctx.writeEnvVar(*name, "")
	if err != nil {
		return nil, err
	}
	return secretSetResult{Name: *name, Changed: changed, Pending: changed}, nil
}

// writeEnvVar заменяет (или удаляет при пустом value) строку NAME=… в env, сохраняя остальные
// строки и комментарии как есть. Права 0640, группа selfvpn.
func (c *Context) writeEnvVar(name, value string) (bool, error) {
	path := c.Paths.Env()
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, apperr.Wrap(apperr.Permission, "не удалось прочитать env", err)
	}
	var out bytes.Buffer
	found := false
	for _, line := range strings.SplitAfter(string(cur), "\n") {
		if line == "" {
			continue
		}
		k, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
		if ok && strings.TrimSpace(k) == name {
			if found || value == "" {
				continue // дубликаты и удаляемое значение выбрасываем
			}
			found = true
			out.WriteString(name + "=" + value + "\n")
			continue
		}
		out.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			out.WriteByte('\n')
		}
	}
	if !found && value != "" {
		out.WriteString(name + "=" + value + "\n")
	}
	if bytes.Equal(out.Bytes(), cur) {
		return false, nil
	}
	if err := fsutil.WriteFileAtomic(path, out.Bytes(), 0o640, paths.ServiceUser); err != nil {
		return false, apperr.Wrap(apperr.Permission, "не удалось записать env", err)
	}
	c.envFile = nil
	return true, nil
}

func secretList() []string {
	out := make([]string, 0, len(secretNames))
	for k := range secretNames {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
