// Package web — HTTP-сервер дашборда и правил (HTMX + html/template).
package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apply"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/system"
)

//go:embed templates/index.html
var templateFS embed.FS

// Config — настройки сервера.
type Config struct {
	Role        rules.Role
	Listen      string              // по умолчанию 127.0.0.1:8080
	RulesPath   string              // YAML с правилами
	OutPath     string              // куда пишем конфиг mihomo (YAML)
	CoreBin     string              // опционально: mihomo, для `mihomo -t`
	ReloadCmd   string              // опционально: вызывается после успешного Apply
	NodePath    string              // node.yaml; по умолчанию рядом с RulesPath
	EgressSocks string              // ingress: host:port egress SOCKS5 (только для создания node.yaml)
	SocksPort   int                 // SOCKS5-вход mihomo; 0 — 1080 (только для создания node.yaml)
	Getenv      func(string) string // PROXY_URL и MIHOMO_SECRET для выходов; nil — окружение процесса
	// AllowedHosts — дополнительные имена в заголовке Host, кроме loopback
	// (localhost, 127.0.0.0/8, ::1). Нужно только при RULESD_ALLOW_REMOTE=1.
	AllowedHosts []string
}

type check struct {
	Name   string
	Status string // ok | warn | err
	Detail string
}

type ruleRow struct {
	Index    int
	Match    string
	Value    string
	Outbound string
}

type pageData struct {
	Role       string
	Listen     string
	RulesPath  string
	OutPath    string
	Default    string
	Outbounds  []string
	MatchTypes []string
	Rules      []ruleRow
	Checks     []check
	Flash      string
	FlashError bool
	LastApply  string
	RulesCount int
}

// Server держит состояние на один процесс (один пользователь).
type Server struct {
	cfg       Config
	mu        sync.Mutex
	tmpl      *template.Template
	lastApply time.Time
	flash     string
	flashErr  bool
}

func (s *Server) nodePath() string {
	if s.cfg.NodePath != "" {
		return s.cfg.NodePath
	}
	return filepath.Join(filepath.Dir(s.cfg.RulesPath), "node.yaml")
}

func (s *Server) getenv(k string) string {
	if s.cfg.Getenv != nil {
		return s.cfg.Getenv(k)
	}
	return os.Getenv(k)
}

// loadRules читает node.yaml (создавая его из флагов при первом запуске) и rules.yaml.
func (s *Server) loadRules() (*node.Node, *rules.File, error) {
	n, err := node.LoadOrCreate(s.nodePath(), node.FromLegacy(s.cfg.Role, s.cfg.SocksPort, s.cfg.EgressSocks))
	if err != nil {
		return nil, nil, err
	}
	f, err := rules.Load(s.cfg.RulesPath, s.cfg.Role, n.Names(), n.DefaultOutbound())
	if err != nil {
		return nil, nil, err
	}
	return n, f, nil
}

// New создаёт сервер и проверяет конфиг на старте.
func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8080"
	}
	if err := requireLoopback(cfg.Listen); err != nil {
		return nil, err
	}
	t, err := template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, tmpl: t}
	if fi, err := os.Stat(cfg.OutPath); err == nil {
		s.lastApply = fi.ModTime()
	}
	return s, nil
}

// Handler возвращает маршруты.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("POST /rules/add", s.handleAdd)
	mux.HandleFunc("POST /rules/delete", s.handleDelete)
	mux.HandleFunc("POST /rules/default", s.handleDefault)
	mux.HandleFunc("POST /apply", s.handleApply)
	return s.guard(mux)
}

// guard закрывает две атаки, против которых «слушаем только 127.0.0.1» не помогает,
// пока на Mac открыт ssh -L:
//   - DNS rebinding: чужой домен резолвится в 127.0.0.1, и страница читает/шлёт
//     запросы к UI. Отсекаем по заголовку Host: только loopback-имена.
//   - CSRF: любой сайт может отправить обычную HTML-форму POST на
//     http://127.0.0.1:8080/apply (CORS preflight для такой формы не нужен).
//     Для изменяющих запросов требуем Sec-Fetch-Site same-origin/none, а если
//     браузер его не прислал — Origin с тем же host, что и Host.
//
// Запросы без обоих заголовков (curl, скрипты) пропускаются: браузеры
// их всегда присылают на POST.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hostAllowed(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if !sameOrigin(r) {
				http.Error(w, "cross-origin request blocked", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, h := range s.cfg.AllowedHosts {
		if strings.EqualFold(strings.TrimSpace(h), host) {
			return true
		}
	}
	return false
}

func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
		// старый браузер или не браузер — проверяем Origin ниже
	default: // cross-site, same-site
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.render(w, s.buildPage())
}

func (s *Server) handleAdd(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, f, err := s.loadRules()
	if err != nil {
		s.setFlash(err.Error(), true)
		s.redirect(w, r)
		return
	}
	match := rules.MatchType(r.FormValue("match"))
	value := r.FormValue("value")
	outbound := r.FormValue("outbound")
	f.Rules = append(f.Rules, rules.Rule{Match: match, Value: value, Outbound: outbound})
	if err := rules.Save(s.cfg.RulesPath, f, n.Names()); err != nil {
		s.setFlash(err.Error(), true)
	} else {
		s.setFlash("Правило добавлено. Нажми «Применить», чтобы записать конфиг.", false)
	}
	s.redirect(w, r)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, f, err := s.loadRules()
	if err != nil {
		s.setFlash(err.Error(), true)
		s.redirect(w, r)
		return
	}
	idx, err := strconv.Atoi(r.FormValue("index"))
	if err != nil || idx < 0 || idx >= len(f.Rules) {
		s.setFlash("Неверный номер правила", true)
		s.redirect(w, r)
		return
	}
	f.Rules = append(f.Rules[:idx], f.Rules[idx+1:]...)
	if err := rules.Save(s.cfg.RulesPath, f, n.Names()); err != nil {
		s.setFlash(err.Error(), true)
	} else {
		s.setFlash("Правило удалено. Нажми «Применить».", false)
	}
	s.redirect(w, r)
}

func (s *Server) handleDefault(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, f, err := s.loadRules()
	if err != nil {
		s.setFlash(err.Error(), true)
		s.redirect(w, r)
		return
	}
	f.Default = r.FormValue("default")
	if err := rules.Save(s.cfg.RulesPath, f, n.Names()); err != nil {
		s.setFlash(err.Error(), true)
	} else {
		s.setFlash("Выход по умолчанию изменён. Нажми «Применить».", false)
	}
	s.redirect(w, r)
}

// handleApply: рендер → проверка mihomo -t → атомарная замена → reload.
// Если проверка падает, прежний конфиг не трогается; если падает reload —
// прежний конфиг возвращается и перезагружается.
func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.apply(); err != nil {
		s.setFlash(err.Error(), true)
	} else {
		s.setFlash("Конфиг применён.", false)
		s.lastApply = time.Now()
	}
	s.redirect(w, r)
}

func (s *Server) apply() error {
	n, f, err := s.loadRules()
	if err != nil {
		return err
	}
	cfg := apply.Config{
		OutPath:  s.cfg.OutPath,
		CoreBin:  s.cfg.CoreBin,
		FileMode: 0o600, // в конфиге пароль прокси
		Getenv:   s.getenv,
	}
	if s.cfg.ReloadCmd != "" {
		cfg.Reload = s.reload
	}
	_, err = apply.Apply(cfg, n, f)
	return err
}

func (s *Server) renderOptions() render.Options {
	return render.Options{Getenv: s.getenv}
}

func (s *Server) reload() ([]byte, error) {
	return exec.Command("sh", "-c", s.cfg.ReloadCmd).CombinedOutput()
}

func (s *Server) buildPage() pageData {
	p := pageData{
		Role:       string(s.cfg.Role),
		Listen:     s.cfg.Listen,
		RulesPath:  s.cfg.RulesPath,
		OutPath:    s.cfg.OutPath,
		MatchTypes: matchTypeNames(),
		Flash:      s.flash,
		FlashError: s.flashErr,
		LastApply:  "никогда",
	}
	if !s.lastApply.IsZero() {
		p.LastApply = s.lastApply.Format("2006-01-02 15:04:05")
	}
	s.flash, s.flashErr = "", false

	n, f, err := s.loadRules()
	if err != nil {
		p.Checks = append(p.Checks, check{"Файл правил", "err", err.Error()})
		return p
	}
	p.Outbounds = n.Names()
	p.Default = f.Default
	p.RulesCount = len(f.Rules)
	for i, rl := range f.Rules {
		p.Rules = append(p.Rules, ruleRow{Index: i, Match: string(rl.Match), Value: rl.Value, Outbound: rl.Outbound})
	}
	p.Checks = append(p.Checks, check{"Файл правил", "ok", fmt.Sprintf("%d правил, роль %s", len(f.Rules), f.Role)})

	p.Checks = append(p.Checks, s.proxyChecks(n, f)...)

	if cfgYAML, err := render.Render(n, f, s.renderOptions()); err != nil {
		p.Checks = append(p.Checks, check{"Рендер mihomo", "err", err.Error()})
	} else {
		p.Checks = append(p.Checks, check{"Рендер mihomo", "ok", fmt.Sprintf("%d байт (в памяти)", len(cfgYAML))})
	}

	switch {
	case s.cfg.CoreBin == "":
		p.Checks = append(p.Checks, check{"mihomo -t", "warn", "бинарь не задан (-core)"})
	default:
		if _, err := os.Stat(s.cfg.OutPath); err != nil {
			p.Checks = append(p.Checks, check{"mihomo -t", "warn", "конфиг ещё не записан, нажми «Применить»"})
		} else if out, err := apply.CoreCheck(s.cfg.CoreBin, s.cfg.OutPath); err != nil {
			p.Checks = append(p.Checks, check{"mihomo -t", "err", system.Tail(out)})
		} else {
			p.Checks = append(p.Checks, check{"mihomo -t", "ok", "текущий конфиг валиден"})
		}
	}

	if s.cfg.ReloadCmd == "" {
		p.Checks = append(p.Checks, check{"Reload", "warn", "команда не задана — конфиг пишется, процесс не перезапускается"})
	} else {
		p.Checks = append(p.Checks, check{"Reload", "ok", "после Apply: " + s.cfg.ReloadCmd})
	}
	return p
}

func (s *Server) render(w http.ResponseWriter, p pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var buf bytes.Buffer
	if err := s.tmpl.Execute(&buf, p); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) setFlash(msg string, isErr bool) {
	s.flash, s.flashErr = msg, isErr
}

func matchTypeNames() []string {
	out := make([]string, 0, len(rules.MatchTypes))
	for _, m := range rules.MatchTypes {
		out = append(out, string(m))
	}
	return out
}

// proxyChecks проверяет выходы, чей URL берётся из переменной окружения.
func (s *Server) proxyChecks(n *node.Node, f *rules.File) []check {
	used := map[string]bool{f.Default: true}
	for _, r := range f.Rules {
		used[r.Outbound] = true
	}
	var out []check
	for _, o := range n.Outbounds {
		if o.FromEnv == "" {
			continue
		}
		name := "Прокси " + o.Name
		raw := s.getenv(o.FromEnv)
		switch {
		case raw == "" && used[o.Name]:
			out = append(out, check{name, "err", "правила используют " + o.Name + ", но " + o.FromEnv + " не задан"})
		case raw == "":
			out = append(out, check{name, "warn", o.FromEnv + " не задан — выход " + o.Name + " недоступен"})
		default:
			pu, err := render.ParseProxyURL(raw)
			if err != nil {
				out = append(out, check{name, "err", err.Error()})
				break
			}
			out = append(out, check{name, "ok", fmt.Sprintf("%s://%s:%d (пароль скрыт)", pu.Type, pu.Host, pu.Port)})
		}
	}
	return out
}

func requireLoopback(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", listen, err)
	}
	ip := net.ParseIP(host)
	if host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	if os.Getenv("RULESD_ALLOW_REMOTE") == "1" {
		return nil
	}
	return errors.New("listen не на loopback; для внешнего адреса задай RULESD_ALLOW_REMOTE=1 (без auth — не делать)")
}
