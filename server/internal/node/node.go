// Package node — описание узла (node.yaml): роль, порты и выходы (outbounds), в том числе группы.
package node

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

const (
	TypeSocks5      = "socks5"
	TypeHTTP        = "http"
	TypeHTTPS       = "https"
	TypeFallback    = "fallback"
	TypeURLTest     = "url-test"
	TypeLoadBalance = "load-balance"
)

const (
	DefaultSocksPort      = 1080
	DefaultControllerPort = 9090
	DefaultCheckURL       = "https://www.gstatic.com/generate_204"
	DefaultInterval       = 30
)

// Direct — встроенный выход «в интернет с этого узла»; в node.yaml не описывается.
const Direct = "direct"

var (
	proxyTypes = []string{TypeSocks5, TypeHTTP, TypeHTTPS}
	groupTypes = []string{TypeFallback, TypeURLTest, TypeLoadBalance}

	nameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	envKeyRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	reserved = map[string]bool{"direct": true, "reject": true, "global": true, "compatible": true, "pass": true, "dns-out": true}
)

// Outbound — прокси (socks5/http/https) или группа (fallback/url-test/load-balance).
type Outbound struct {
	Name     string   `yaml:"name" json:"name"`
	Type     string   `yaml:"type" json:"type"`
	Address  string   `yaml:"address,omitempty" json:"address,omitempty"`     // host:port
	FromEnv  string   `yaml:"from_env,omitempty" json:"from_env,omitempty"`   // переменная с URL прокси; схема URL определяет тип
	Members  []string `yaml:"members,omitempty" json:"members,omitempty"`     // для групп
	CheckURL string   `yaml:"check_url,omitempty" json:"check_url,omitempty"` // для групп
	Interval int      `yaml:"interval,omitempty" json:"interval,omitempty"`   // секунды, для групп
}

func (o Outbound) IsGroup() bool { return contains(groupTypes, o.Type) }

type Node struct {
	Role           rules.Role `yaml:"role" json:"role"`
	SocksPort      int        `yaml:"socks_port" json:"socks_port"`
	ControllerPort int        `yaml:"controller_port,omitempty" json:"controller_port"`
	Outbounds      []Outbound `yaml:"outbounds" json:"outbounds"`
}

// Names — все имена, которые можно ставить в правилах: direct и описанные выходы.
func (n *Node) Names() []string {
	out := []string{Direct}
	for _, o := range n.Outbounds {
		out = append(out, o.Name)
	}
	return out
}

// Find ищет выход по имени.
func (n *Node) Find(name string) *Outbound {
	for i := range n.Outbounds {
		if n.Outbounds[i].Name == name {
			return &n.Outbounds[i]
		}
	}
	return nil
}

// DefaultOutbound — выход по умолчанию для нового rules.yaml.
func (n *Node) DefaultOutbound() string {
	if n.Role == rules.RoleIngress {
		if n.Find("egress") != nil {
			return "egress"
		}
	}
	return Direct
}

// New создаёт узел с портами по умолчанию.
func New(role rules.Role) *Node {
	return &Node{Role: role, SocksPort: DefaultSocksPort, ControllerPort: DefaultControllerPort, Outbounds: []Outbound{}}
}

// FromLegacy строит node.yaml из старых флагов и окружения: ingress получает SOCKS5-выход
// egress на локальном конце ssh -L, egress — выход proxy из PROXY_URL.
func FromLegacy(role rules.Role, socksPort int, egressSocks string) *Node {
	n := New(role)
	if socksPort != 0 {
		n.SocksPort = socksPort
	}
	switch role {
	case rules.RoleIngress:
		n.Outbounds = append(n.Outbounds, Outbound{Name: "egress", Type: TypeSocks5, Address: egressSocks})
	case rules.RoleEgress:
		n.Outbounds = append(n.Outbounds, Outbound{Name: "proxy", Type: TypeHTTP, FromEnv: "PROXY_URL"})
	}
	return n
}

// Normalize подставляет значения по умолчанию.
func (n *Node) Normalize() {
	if n.SocksPort == 0 {
		n.SocksPort = DefaultSocksPort
	}
	if n.ControllerPort == 0 {
		n.ControllerPort = DefaultControllerPort
	}
	if n.Outbounds == nil {
		n.Outbounds = []Outbound{}
	}
	for i := range n.Outbounds {
		o := &n.Outbounds[i]
		o.Name = strings.TrimSpace(o.Name)
		o.Type = strings.ToLower(strings.TrimSpace(o.Type))
		o.Address = strings.TrimSpace(o.Address)
		if o.IsGroup() {
			if o.CheckURL == "" {
				o.CheckURL = DefaultCheckURL
			}
			if o.Interval == 0 {
				o.Interval = DefaultInterval
			}
		}
	}
}

// Validate проверяет узел целиком (после Normalize).
func (n *Node) Validate() error {
	if n == nil {
		return errors.New("пустой node.yaml")
	}
	n.Normalize()
	if n.Role != rules.RoleIngress && n.Role != rules.RoleEgress {
		return fmt.Errorf("неизвестная роль %q", n.Role)
	}
	if err := checkPort("socks_port", n.SocksPort); err != nil {
		return err
	}
	if err := checkPort("controller_port", n.ControllerPort); err != nil {
		return err
	}
	if n.SocksPort == n.ControllerPort {
		return errors.New("socks_port и controller_port не могут совпадать")
	}

	byName := map[string]*Outbound{}
	for i := range n.Outbounds {
		o := &n.Outbounds[i]
		if !nameRE.MatchString(o.Name) {
			return fmt.Errorf("выход %d: имя %q недопустимо (латиница, цифры, - и _, до 32 символов)", i+1, o.Name)
		}
		if reserved[strings.ToLower(o.Name)] {
			return fmt.Errorf("имя %q зарезервировано", o.Name)
		}
		if byName[o.Name] != nil {
			return fmt.Errorf("имя выхода %q повторяется", o.Name)
		}
		byName[o.Name] = o
	}

	for _, o := range n.Outbounds {
		switch {
		case contains(proxyTypes, o.Type):
			if err := validateProxy(o); err != nil {
				return err
			}
		case contains(groupTypes, o.Type):
			if err := validateGroup(o, byName); err != nil {
				return err
			}
		default:
			return fmt.Errorf("выход %q: неизвестный тип %q", o.Name, o.Type)
		}
	}
	return checkCycles(n.Outbounds, byName)
}

func validateProxy(o Outbound) error {
	if len(o.Members) != 0 || o.CheckURL != "" || o.Interval != 0 {
		return fmt.Errorf("выход %q: members/check_url/interval только для групп", o.Name)
	}
	switch {
	case o.Address != "" && o.FromEnv != "":
		return fmt.Errorf("выход %q: задайте либо address, либо from_env", o.Name)
	case o.FromEnv != "":
		if !envKeyRE.MatchString(o.FromEnv) {
			return fmt.Errorf("выход %q: from_env %q не похоже на имя переменной", o.Name, o.FromEnv)
		}
	case o.Address != "":
		if err := ValidateAddress(o.Address); err != nil {
			return fmt.Errorf("выход %q: %w", o.Name, err)
		}
	default:
		return fmt.Errorf("выход %q: нужен address или from_env", o.Name)
	}
	return nil
}

func validateGroup(o Outbound, byName map[string]*Outbound) error {
	if o.Address != "" || o.FromEnv != "" {
		return fmt.Errorf("группа %q: address и from_env не нужны", o.Name)
	}
	if len(o.Members) == 0 {
		return fmt.Errorf("группа %q: нет members", o.Name)
	}
	seen := map[string]bool{}
	for _, m := range o.Members {
		if m == o.Name {
			return fmt.Errorf("группа %q включает саму себя", o.Name)
		}
		if byName[m] == nil {
			return fmt.Errorf("группа %q: участник %q не описан в outbounds", o.Name, m)
		}
		if seen[m] {
			return fmt.Errorf("группа %q: участник %q повторяется", o.Name, m)
		}
		seen[m] = true
	}
	u, err := url.Parse(o.CheckURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(o.CheckURL, " \t\r\n\"'") {
		return fmt.Errorf("группа %q: check_url должен быть http(s)-адресом", o.Name)
	}
	if o.Interval < 5 || o.Interval > 3600 {
		return fmt.Errorf("группа %q: interval должен быть от 5 до 3600 секунд", o.Name)
	}
	return nil
}

func checkCycles(list []Outbound, byName map[string]*Outbound) error {
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var visit func(name string) error
	visit = func(name string) error {
		switch color[name] {
		case grey:
			return fmt.Errorf("группы образуют цикл через %q", name)
		case black:
			return nil
		}
		color[name] = grey
		for _, m := range byName[name].Members {
			if err := visit(m); err != nil {
				return err
			}
		}
		color[name] = black
		return nil
	}
	for _, o := range list {
		if err := visit(o.Name); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAddress проверяет host:port без пробелов и спецсимволов.
func ValidateAddress(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("адрес %q: ожидается host:port", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("адрес %q: порт вне 1–65535", addr)
	}
	if net.ParseIP(host) == nil {
		if err := rules.ValidateDomain(host); err != nil {
			return fmt.Errorf("адрес %q: %w", addr, err)
		}
	}
	return nil
}

func checkPort(name string, p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%s %d вне 1–65535", name, p)
	}
	return nil
}

// Parse разбирает YAML (или JSON) и проверяет узел.
func Parse(data []byte) (*Node, error) {
	var n Node
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&n); err != nil {
		return nil, fmt.Errorf("разбор node.yaml: %w", err)
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return &n, nil
}

// Read читает и проверяет файл; отсутствующий файл — errors.Is(err, os.ErrNotExist).
func Read(path string) (*Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	n, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return n, nil
}

// Marshal — канонический YAML узла.
func (n *Node) Marshal() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return yaml.Marshal(n)
}

// Revision — sha256 канонического YAML.
func (n *Node) Revision() (string, error) {
	data, err := n.Marshal()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Save атомарно пишет node.yaml с правами 0640 (группа selfvpn, если есть).
func Save(path string, n *Node) error {
	data, err := n.Marshal()
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data, 0o640, paths.ServiceUser)
}

// LoadOrCreate читает node.yaml; если файла нет — создаёт из legacy-параметров.
// Роль в файле должна совпадать с ожидаемой.
func LoadOrCreate(path string, legacy *Node) (*Node, error) {
	n, err := Read(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := Save(path, legacy); err != nil {
			return nil, err
		}
		return legacy, nil
	}
	if err != nil {
		return nil, err
	}
	if legacy != nil && legacy.Role != "" && n.Role != legacy.Role {
		return nil, fmt.Errorf("в %s роль %q, а приложение запущено как %q", path, n.Role, legacy.Role)
	}
	return n, nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
