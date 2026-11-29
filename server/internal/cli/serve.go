package cli

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/web"
)

// runServe — прежний веб-интерфейс; уходит вместе с пакетом web, когда редактор переедет в приложение.
func runServe(ctx *Context, args []string) int {
	env := ctx.Env
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	role := fs.String("role", envOr(env, "SELFVPN_ROLE", "egress"), "ingress | egress")
	listen := fs.String("listen", envOr(env, "RULESD_LISTEN", "127.0.0.1:8080"), "адрес UI (только loopback без RULESD_ALLOW_REMOTE=1)")
	rulesPath := fs.String("rules", envOr(env, "RULESD_RULES", ctx.Paths.Rules()), "путь к YAML с правилами")
	outPath := fs.String("out", envOr(env, "RULESD_OUT", ctx.Paths.Mihomo()), "куда писать конфиг mihomo")
	core := fs.String("core", envOr(env, "RULESD_CORE", ""), "путь к mihomo (для проверки -t)")
	reload := fs.String("reload", envOr(env, "RULESD_RELOAD_CMD", ""), "команда после успешного apply, например systemctl restart selfvpn-mihomo")
	socksPort := fs.Int("socks-port", envInt(env, "RULESD_SOCKS_PORT", 1080), "SOCKS5-вход mihomo на 127.0.0.1 (сюда приходит ssh -L)")
	egressSocks := fs.String("egress-socks", envOr(env, "RULESD_EGRESS_SOCKS", "127.0.0.1:16154"), "ingress: SOCKS5 egress (локальный конец ssh -L до mihomo на egress)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	cfg := web.Config{
		Role:        rules.Role(*role),
		Listen:      *listen,
		RulesPath:   *rulesPath,
		OutPath:     *outPath,
		CoreBin:     *core,
		ReloadCmd:   *reload,
		EgressSocks: *egressSocks,
		SocksPort:   *socksPort,
		NodePath:    envOr(env, "RULESD_NODE", ctx.Paths.Node()),
		Getenv:      serveGetenv(ctx),
	}
	if v := env.getenv("RULESD_ALLOWED_HOSTS"); v != "" {
		cfg.AllowedHosts = strings.Split(v, ",")
	}

	srv, err := web.New(cfg)
	if err != nil {
		fmt.Fprintf(env.Stderr, "rulesd: %v\n", err)
		return exitError
	}
	log.Printf("rulesd role=%s listen=%s rules=%s out=%s", cfg.Role, cfg.Listen, cfg.RulesPath, cfg.OutPath)
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := hs.ListenAndServe(); err != nil {
		fmt.Fprintf(env.Stderr, "rulesd: %v\n", err)
		return exitError
	}
	return exitOK
}

// serveGetenv отдаёт PROXY_URL (с запасным SOCKS5_URL из старых установок) и остальное из env-файла и окружения.
func serveGetenv(ctx *Context) func(string) string {
	base := ctx.getenv
	return func(k string) string {
		v := base(k)
		if v == "" && k == "PROXY_URL" {
			v = base("SOCKS5_URL")
		}
		return v
	}
}

func envInt(env Env, k string, def int) int {
	if v := env.getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
		log.Printf("rulesd: %s=%q не число, беру %d", k, v, def)
	}
	return def
}

func envOr(env Env, k, def string) string {
	if v := env.getenv(k); v != "" {
		return v
	}
	return def
}
