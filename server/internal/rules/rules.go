// Package rules хранит правила маршрутизации «что → куда» и проверяет их.
package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/feerichnii/vps_manager/server/internal/fsutil"
	"github.com/feerichnii/vps_manager/server/internal/paths"
)

type Role string

const (
	RoleIngress Role = "ingress"
	RoleEgress  Role = "egress"
)

type MatchType string

const (
	MatchDomain       MatchType = "domain"
	MatchDomainSuffix MatchType = "domain_suffix"
	MatchIPCIDR       MatchType = "ip_cidr" // IPv4 или IPv6, например 203.0.113.0/24
)

// MatchTypes — все типы правил в порядке показа в UI.
var MatchTypes = []MatchType{MatchDomainSuffix, MatchDomain, MatchIPCIDR}

// OutDirect — встроенный выход «в интернет с этого узла». Остальные выходы
// описаны в node.yaml, и допустимые имена передаются в Validate.
const OutDirect = "direct"

type Rule struct {
	Match    MatchType `yaml:"match" json:"match"`
	Value    string    `yaml:"value" json:"value"`
	Outbound string    `yaml:"outbound" json:"outbound"`
}

type File struct {
	Role    Role   `yaml:"role" json:"role"`
	Default string `yaml:"default" json:"default"`
	Rules   []Rule `yaml:"rules" json:"rules"`
}

// Seed возвращает пустой набор: куда что направлять, решает оператор.
func Seed(role Role, defaultOutbound string) *File {
	return &File{Role: role, Default: defaultOutbound, Rules: []Rule{}}
}

// NormalizeValue приводит домен к виду без пробелов, в нижнем регистре,
// без точки на конце и без ведущих «*.» / «.»: mihomo ждёт в DOMAIN-SUFFIX
// просто «ru», а не «.ru» или «*.ru».
func NormalizeValue(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimSuffix(v, ".")
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimLeft(v, ".")
	return v
}

// NormalizeCIDR приводит CIDR к каноническому виду сети: «10.1.2.3/8» → «10.0.0.0/8».
// Голый IP без маски считается одиночным адресом (/32 или /128).
func NormalizeCIDR(v string) (string, error) {
	v = strings.TrimSpace(v)
	if !strings.Contains(v, "/") {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("ожидается CIDR вида 1.2.3.0/24")
		}
		return netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String(), nil
	}
	pfx, err := netip.ParsePrefix(v)
	if err != nil {
		return "", fmt.Errorf("ожидается CIDR вида 1.2.3.0/24")
	}
	if pfx.Addr().Zone() != "" {
		return "", fmt.Errorf("зона IPv6 недопустима")
	}
	return pfx.Masked().String(), nil
}

// ValidateDomain проверяет, что v — имя хоста (или суффикс) из ASCII-меток.
// Значение подставляется в строку правила mihomo через запятую, поэтому
// разрешено только [a-z0-9_-] и точки: ни запятых, ни пробелов, ни прочего.
// Кириллические домены нужно вводить в punycode (xn--...).
func ValidateDomain(v string) error {
	if v == "" {
		return errors.New("пустое значение")
	}
	if len(v) > 253 {
		return errors.New("длиннее 253 символов")
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" {
			return errors.New("пустая метка (две точки подряд)")
		}
		if len(label) > 63 {
			return fmt.Errorf("метка %q длиннее 63 символов", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("метка %q начинается или кончается дефисом", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			case c >= 0x80:
				return errors.New("не-ASCII символы: введите домен в punycode (xn--...)")
			default:
				return fmt.Errorf("недопустимый символ %q", c)
			}
		}
	}
	return nil
}

// Validate проверяет файл целиком. Возвращает первую найденную ошибку.
// allowed — имена выходов, известные узлу (node.Names()); nil отключает эту проверку
// (для старых записей истории, чьи выходы могли исчезнуть из node.yaml).
func Validate(f *File, allowed []string) error {
	if f == nil {
		return errors.New("пустой файл правил")
	}
	if f.Role != RoleIngress && f.Role != RoleEgress {
		return fmt.Errorf("неизвестная роль %q", f.Role)
	}
	if allowed != nil && !contains(allowed, f.Default) {
		return fmt.Errorf("default %q не описан в node.yaml", f.Default)
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		switch r.Match {
		case MatchDomain, MatchDomainSuffix:
			r.Value = NormalizeValue(r.Value)
			if err := ValidateDomain(r.Value); err != nil {
				return fmt.Errorf("правило %d: некорректное значение %q: %w", i+1, r.Value, err)
			}
		case MatchIPCIDR:
			v, err := NormalizeCIDR(r.Value)
			if err != nil {
				return fmt.Errorf("правило %d: некорректный CIDR %q: %w", i+1, r.Value, err)
			}
			r.Value = v
		default:
			return fmt.Errorf("правило %d: неизвестный match %q", i+1, r.Match)
		}
		if allowed != nil && !contains(allowed, r.Outbound) {
			return fmt.Errorf("правило %d: выход %q не описан в node.yaml", i+1, r.Outbound)
		}
		key := string(r.Match) + "|" + r.Value
		if seen[key] {
			return fmt.Errorf("правило %d: дубликат %s %s", i+1, r.Match, r.Value)
		}
		seen[key] = true
	}
	return nil
}

// Load читает YAML. Если файла нет — создаёт стартовый набор для роли и сохраняет его.
func Load(path string, role Role, allowed []string, defaultOutbound string) (*File, error) {
	f, err := Read(path, allowed)
	if errors.Is(err, os.ErrNotExist) {
		f = Seed(role, defaultOutbound)
		if err := Save(path, f, allowed); err != nil {
			return nil, err
		}
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if f.Role != role {
		return nil, fmt.Errorf("в файле роль %q, а приложение запущено как %q", f.Role, role)
	}
	return f, nil
}

// Read читает и проверяет файл правил, ничего не создавая.
// Если файла нет, ошибка удовлетворяет errors.Is(err, os.ErrNotExist).
func Read(path string, allowed []string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("разбор %s: %w", path, err)
	}
	if f.Rules == nil {
		f.Rules = []Rule{}
	}
	if err := Validate(&f, allowed); err != nil {
		return nil, err
	}
	return &f, nil
}

// Parse разбирает YAML/JSON файла правил (без чтения с диска) и проверяет по allowed.
// Если в данных нет role, подставляется defaultRole.
func Parse(data []byte, defaultRole Role, allowed []string) (*File, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("разбор правил: %w", err)
	}
	if f.Role == "" {
		f.Role = defaultRole
	}
	if f.Rules == nil {
		f.Rules = []Rule{}
	}
	if err := Validate(&f, allowed); err != nil {
		return nil, err
	}
	return &f, nil
}

// Revision — sha256 канонического YAML проверенного файла правил.
// Меняется при любом изменении роли, default или списка правил.
func Revision(f *File) (string, error) {
	c := *f
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	data, err := yaml.Marshal(&c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Marshal — канонический YAML файла правил после проверки.
func Marshal(f *File, allowed []string) ([]byte, error) {
	if err := Validate(f, allowed); err != nil {
		return nil, err
	}
	if f.Rules == nil {
		f.Rules = []Rule{}
	}
	return yaml.Marshal(f)
}

// Save атомарно пишет файл (0640, группа selfvpn, если есть).
func Save(path string, f *File, allowed []string) error {
	data, err := Marshal(f, allowed)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data, 0o640, paths.ServiceUser)
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
