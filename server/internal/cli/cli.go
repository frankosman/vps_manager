// Package cli — подкоманды rulesd. Контракт (api: 1): каждая команда пишет в stdout
// ровно один JSON-объект и выходит с кодом 0; при ошибке — {"error":{...}} и код ≠ 0.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/envfile"
	"github.com/feerichnii/vps_manager/server/internal/paths"
)

// APIVersion растёт при несовместимых изменениях формата ответов.
const APIVersion = 1

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// Env — всё, что команды берут снаружи; тесты подменяют.
type Env struct {
	Version string
	Getenv  func(string) string
	Geteuid func() int
	// PortWait — сколько ждать SOCKS-порт после reload; 0 — 5 секунд.
	PortWait time.Duration
	// SkipPortCheck отключает проверку «порт занят» в install (для тестов).
	SkipPortCheck bool
	Stdout        io.Writer
	Stderr        io.Writer
}

func (e Env) getenv(k string) string {
	if e.Getenv != nil {
		return e.Getenv(k)
	}
	return os.Getenv(k)
}

func (e Env) euid() int {
	if e.Geteuid != nil {
		return e.Geteuid()
	}
	return os.Geteuid()
}

// Context передаётся каждой команде.
type Context struct {
	Env     Env
	Paths   paths.Paths
	envFile map[string]string
}

// getenv — переменные из /etc/selfvpn/env, затем окружение процесса.
func (c *Context) getenv(k string) string {
	if c.envFile == nil {
		m, err := envfile.Load(c.Paths.Env())
		if err != nil {
			m = map[string]string{}
		}
		c.envFile = m
	}
	if v, ok := c.envFile[k]; ok {
		return v
	}
	return c.Env.getenv(k)
}

// show убирает тестовый --root из пути, чтобы в сообщениях были настоящие пути.
func (c *Context) show(p string) string { return strings.TrimPrefix(p, c.Paths.Root) }

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

// Main разбирает аргументы, запускает команду и возвращает код выхода.
func Main(args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	args, root, err := splitGlobal(args)
	if err != nil {
		return fail(env, err)
	}
	ctx := &Context{Env: env, Paths: paths.Paths{Root: root}}

	if len(args) == 0 {
		fmt.Fprintln(env.Stderr, "rulesd: подкоманда не указана, запускаю serve (устарело: используйте `rulesd serve`)")
		return runServe(ctx, nil)
	}
	if strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" {
		fmt.Fprintln(env.Stderr, "rulesd: флаги без подкоманды — устаревший режим serve; используйте `rulesd serve`")
		return runServe(ctx, args)
	}

	cmd, rest := args[0], args[1:]
	if cmd == "serve" {
		return runServe(ctx, rest)
	}
	res, err := dispatch(ctx, cmd, rest)
	if err != nil {
		return fail(env, err)
	}
	if err := writeJSON(env.Stdout, res); err != nil {
		fmt.Fprintln(env.Stderr, "rulesd:", err)
		return exitError
	}
	return exitOK
}

// splitGlobal вытаскивает --json (всегда включён) и --root (только для тестов) из любого места.
func splitGlobal(args []string) (rest []string, root string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json":
		case a == "--root" || a == "-root":
			if i+1 >= len(args) {
				return nil, "", usageError{"--root требует значение"}
			}
			root = args[i+1]
			i++
		case strings.HasPrefix(a, "--root="):
			root = strings.TrimPrefix(a, "--root=")
		default:
			rest = append(rest, a)
		}
	}
	return rest, root, nil
}

func dispatch(ctx *Context, cmd string, args []string) (any, error) {
	switch cmd {
	case "version":
		return cmdVersion(ctx, args)
	case "rules":
		return dispatchRules(ctx, args)
	case "node":
		return dispatchNode(ctx, args)
	case "route":
		return cmdRoute(ctx, args)
	case "diff":
		return cmdDiff(ctx, args)
	case "apply":
		return cmdApply(ctx, args)
	case "history":
		return cmdHistory(ctx, args)
	case "rollback":
		return cmdRollback(ctx, args)
	case "doctor":
		return cmdDoctor(ctx, args)
	case "link":
		return dispatchLink(ctx, args)
	case "status":
		return cmdStatus(ctx, args)
	case "install":
		return cmdInstall(ctx, args)
	case "uninstall":
		return cmdUninstall(ctx, args)
	case "secret":
		return dispatchSecret(ctx, args)
	case "help", "-h", "--help":
		return nil, usageError{usageText}
	}
	return nil, usageError{fmt.Sprintf("неизвестная команда %q\n%s", cmd, usageText)}
}

func dispatchRules(ctx *Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, usageError{"rules: нужна подкоманда (show, replace)"}
	}
	switch args[0] {
	case "show":
		return cmdRulesShow(ctx, args[1:])
	case "replace":
		return cmdRulesReplace(ctx, args[1:])
	}
	return nil, usageError{fmt.Sprintf("rules: неизвестная подкоманда %q", args[0])}
}

const usageText = `rulesd <команда> [--json]
  version
  node show | node set --file F [--if-revision REV]
  rules show | rules replace --file F --if-revision REV
  route HOST_OR_IP[:PORT]
  diff
  apply
  history
  rollback ID
  doctor
  install --role ingress|egress --release-dir DIR [--socks-port N]
  uninstall [--purge]
  link keygen | link authorize --name N --public-key KEY | link revoke --name N
  link add --name N --host H --host-key-file F [...] | link remove --name N
  secret status | secret set --name PROXY_URL --file F | secret unset --name PROXY_URL
  status
  serve   (устаревший веб-интерфейс)`

type errorBody struct {
	Error *apperr.Error `json:"error"`
}

func fail(env Env, err error) int {
	var u usageError
	if asUsage(err, &u) {
		fmt.Fprintln(env.Stderr, "rulesd:", u.msg)
		_ = writeJSON(env.Stdout, errorBody{apperr.New(apperr.Validation, u.msg)})
		return exitUsage
	}
	_ = writeJSON(env.Stdout, errorBody{apperr.From(err)})
	return exitError
}

func asUsage(err error, u *usageError) bool {
	v, ok := err.(usageError)
	if ok {
		*u = v
	}
	return ok
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
