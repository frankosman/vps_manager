// Package render превращает правила в конфиг mihomo (Clash Meta).
//
// Обе роли принимают трафик одинаково: SOCKS5 на 127.0.0.1, куда приходит
// ssh -L (Mac → ingress, ingress → egress). Клиенты (Surge, браузер) передают
// в SOCKS5 имя хоста, поэтому правила по домену срабатывают без sniffing.
// Sniffer с override-destination — страховка для клиентов, которые присылают
// голый IP: outbound proxy получит CONNECT по имени из SNI или Host.
package render

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

// Options — входные данные для рендера.
type Options struct {
	// Getenv отдаёт значения переменных для выходов с from_env (PROXY_URL)
	// и MIHOMO_SECRET. nil — окружение процесса.
	Getenv func(string) string
}

// Comment-метки в начале конфига: по ним `rulesd diff` узнаёт, из каких правил и какого
// node.yaml собран работающий mihomo.yaml.
const (
	RulesRevisionKey = "selfvpn-rules-revision"
	NodeRevisionKey  = "selfvpn-node-revision"
)

type proxyEntry struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Server   string `yaml:"server"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
	TLS      bool   `yaml:"tls,omitempty"`
}

type groupEntry struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Proxies  []string `yaml:"proxies"`
	URL      string   `yaml:"url"`
	Interval int      `yaml:"interval"`
	Strategy string   `yaml:"strategy,omitempty"`
}

type sniffPorts struct {
	Ports []int `yaml:"ports"`
}

type sniffer struct {
	Enable              bool                  `yaml:"enable"`
	OverrideDestination bool                  `yaml:"override-destination"`
	ForceDNSMapping     bool                  `yaml:"force-dns-mapping"`
	ParsePureIP         bool                  `yaml:"parse-pure-ip"`
	Sniff               map[string]sniffPorts `yaml:"sniff"`
}

type config struct {
	Mode        string       `yaml:"mode"`
	LogLevel    string       `yaml:"log-level"`
	AllowLAN    bool         `yaml:"allow-lan"`
	BindAddress string       `yaml:"bind-address"`
	SocksPort   int          `yaml:"socks-port"`
	Sniffer     sniffer      `yaml:"sniffer"`
	Controller  string       `yaml:"external-controller,omitempty"`
	Secret      string       `yaml:"secret,omitempty"`
	Proxies     []proxyEntry `yaml:"proxies,omitempty"`
	Groups      []groupEntry `yaml:"proxy-groups,omitempty"`
	Rules       []string     `yaml:"rules"`
}

// ProxyURL — разобранный URL прокси (PROXY_URL).
type ProxyURL struct {
	Type     string // http | socks5
	TLS      bool
	Host     string
	Port     int
	Username string
	Password string
}

// ParseProxyURL разбирает scheme://user:pass@host:port. Схема определяет тип прокси:
// http, https (HTTP-прокси поверх TLS), socks5/socks5h. Текст исходного URL в ошибки
// не попадает: в нём пароль.
func ParseProxyURL(raw string) (*ProxyURL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("URL прокси не разобран (ожидается scheme://user:pass@host:port)")
	}
	p := &ProxyURL{Host: u.Hostname()}
	var defPort int
	switch strings.ToLower(u.Scheme) {
	case "http":
		p.Type, defPort = "http", 80
	case "https":
		p.Type, p.TLS, defPort = "http", true, 443
	case "socks5", "socks5h":
		p.Type, defPort = "socks5", 1080
	default:
		return nil, fmt.Errorf("схема %q не поддерживается (http, https, socks5)", u.Scheme)
	}
	p.Port = defPort
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("порт прокси некорректен")
		}
		p.Port = n
	}
	p.Username = u.User.Username()
	p.Password, _ = u.User.Password()
	return p, nil
}

// Render строит YAML mihomo из узла и правил.
func Render(n *node.Node, f *rules.File, opt Options) ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	if f.Role != n.Role {
		return nil, fmt.Errorf("роль в rules.yaml (%s) не совпадает с node.yaml (%s)", f.Role, n.Role)
	}
	if err := rules.Validate(f, n.Names()); err != nil {
		return nil, err
	}
	getenv := opt.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := config{
		Mode:        "rule",
		LogLevel:    "info",
		AllowLAN:    false,
		BindAddress: "127.0.0.1",
		SocksPort:   n.SocksPort,
		Sniffer: sniffer{
			Enable:              true,
			OverrideDestination: true, // CONNECT в прокси пойдёт по домену из SNI/Host
			ParsePureIP:         true, // подменять и когда клиент пришёл по голому IP
			Sniff: map[string]sniffPorts{
				"TLS":  {Ports: []int{443}},
				"HTTP": {Ports: []int{80}},
			},
		},
	}
	if secret := getenv("MIHOMO_SECRET"); secret != "" {
		cfg.Controller = fmt.Sprintf("127.0.0.1:%d", n.ControllerPort)
		cfg.Secret = secret
	}

	needed := neededOutbounds(n, f)
	skipped := map[string]error{}

	for _, o := range n.Outbounds {
		if o.IsGroup() {
			continue
		}
		pe, err := proxyEntryFor(o, getenv)
		if err != nil {
			skipped[o.Name] = err
			continue
		}
		cfg.Proxies = append(cfg.Proxies, pe)
	}
	// Группа с пропущенным участником пропускается сама, пока набор не перестанет меняться.
	for changed := true; changed; {
		changed = false
		for _, o := range n.Outbounds {
			if !o.IsGroup() || skipped[o.Name] != nil {
				continue
			}
			for _, m := range o.Members {
				if skipped[m] != nil {
					skipped[o.Name] = fmt.Errorf("в группе %s недоступен участник %s", o.Name, m)
					changed = true
					break
				}
			}
		}
	}
	for _, o := range n.Outbounds {
		if err := skipped[o.Name]; err != nil && needed[o.Name] {
			return nil, fmt.Errorf("правила используют %s: %w", o.Name, err)
		}
	}
	for _, o := range n.Outbounds {
		if !o.IsGroup() || skipped[o.Name] != nil {
			continue
		}
		g := groupEntry{Name: o.Name, Type: o.Type, Proxies: o.Members, URL: o.CheckURL, Interval: o.Interval}
		if o.Type == node.TypeLoadBalance {
			g.Strategy = "consistent-hashing"
		}
		cfg.Groups = append(cfg.Groups, g)
	}

	for _, r := range f.Rules {
		cfg.Rules = append(cfg.Rules, ruleLine(r))
	}
	cfg.Rules = append(cfg.Rules, "MATCH,"+target(f.Default))

	body, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	rr, err := rules.Revision(f)
	if err != nil {
		return nil, err
	}
	nr, err := n.Revision()
	if err != nil {
		return nil, err
	}
	head := fmt.Sprintf("# %s: %s\n# %s: %s\n", RulesRevisionKey, rr, NodeRevisionKey, nr)
	return append([]byte(head), body...), nil
}

// Revisions достаёт из готового mihomo.yaml ревизии правил и узла (пусто, если меток нет).
func Revisions(cfg []byte) (rulesRev, nodeRev string) {
	for _, line := range strings.Split(string(cfg), "\n") {
		if !strings.HasPrefix(line, "#") {
			break
		}
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case RulesRevisionKey:
			rulesRev = strings.TrimSpace(v)
		case NodeRevisionKey:
			nodeRev = strings.TrimSpace(v)
		}
	}
	return rulesRev, nodeRev
}

// neededOutbounds — выходы, на которые ссылаются правила, с участниками групп.
func neededOutbounds(n *node.Node, f *rules.File) map[string]bool {
	needed := map[string]bool{}
	var add func(name string)
	add = func(name string) {
		if needed[name] {
			return
		}
		needed[name] = true
		if o := n.Find(name); o != nil {
			for _, m := range o.Members {
				add(m)
			}
		}
	}
	add(f.Default)
	for _, r := range f.Rules {
		add(r.Outbound)
	}
	return needed
}

func proxyEntryFor(o node.Outbound, getenv func(string) string) (proxyEntry, error) {
	if o.FromEnv != "" {
		raw := getenv(o.FromEnv)
		if raw == "" {
			return proxyEntry{}, fmt.Errorf("переменная %s не задана", o.FromEnv)
		}
		p, err := ParseProxyURL(raw)
		if err != nil {
			return proxyEntry{}, fmt.Errorf("%s: %w", o.FromEnv, err)
		}
		return proxyEntry{Name: o.Name, Type: p.Type, Server: p.Host, Port: p.Port, Username: p.Username, Password: p.Password, TLS: p.TLS}, nil
	}
	host, port, err := splitHostPort(o.Address)
	if err != nil {
		return proxyEntry{}, err
	}
	pe := proxyEntry{Name: o.Name, Type: o.Type, Server: host, Port: port}
	if o.Type == node.TypeHTTPS {
		pe.Type, pe.TLS = "http", true
	}
	return pe, nil
}

// ruleLine строит строку правила mihomo. Значение уже проверено rules.Validate.
//
// CIDR-правила рендерятся с no-resolve: они срабатывают только на соединения,
// пришедшие с IP (приложения с зашитыми адресами). Без no-resolve
// mihomo резолвил бы каждый домен, дошедший до такого правила, — лишняя
// задержка и DNS-запрос на каждое соединение.
func ruleLine(r rules.Rule) string {
	switch r.Match {
	case rules.MatchDomain:
		return fmt.Sprintf("DOMAIN,%s,%s", r.Value, target(r.Outbound))
	case rules.MatchIPCIDR:
		kind := "IP-CIDR"
		if pfx, err := netip.ParsePrefix(r.Value); err == nil && pfx.Addr().Is6() {
			kind = "IP-CIDR6"
		}
		return fmt.Sprintf("%s,%s,%s,no-resolve", kind, r.Value, target(r.Outbound))
	default:
		return fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", r.Value, target(r.Outbound))
	}
}

// target переводит наш outbound в имя цели mihomo.
func target(out string) string {
	if out == rules.OutDirect {
		return "DIRECT"
	}
	return out
}

func splitHostPort(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("ожидается host:port, получено %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("порт в %q некорректен", addr)
	}
	return host, port, nil
}
