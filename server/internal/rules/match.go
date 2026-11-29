package rules

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Target — то, к чему обращается клиент: домен или IP (порт правилами не учитывается).
type Target struct {
	Host string
	IP   netip.Addr // валиден, если клиент пришёл по IP
}

// IsIP — клиент указал голый IP.
func (t Target) IsIP() bool { return t.IP.IsValid() }

// ParseTarget разбирает host, host:port, ip, ip:port, [ipv6]:port.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("пустая цель")
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return Target{Host: ip.String(), IP: ip.Unmap()}, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if err := ValidateDomain(host); err != nil {
		return Target{}, fmt.Errorf("цель %q: %w", s, err)
	}
	return Target{Host: host}, nil
}

// Matches повторяет логику mihomo: DOMAIN и DOMAIN-SUFFIX смотрят на имя хоста,
// IP-CIDR (с no-resolve) срабатывает только для соединений, пришедших по IP.
func (r Rule) Matches(t Target) bool {
	switch r.Match {
	case MatchDomain:
		return !t.IsIP() && t.Host == r.Value
	case MatchDomainSuffix:
		return !t.IsIP() && (t.Host == r.Value || strings.HasSuffix(t.Host, "."+r.Value))
	case MatchIPCIDR:
		if !t.IsIP() {
			return false
		}
		pfx, err := netip.ParsePrefix(r.Value)
		return err == nil && pfx.Contains(t.IP)
	}
	return false
}

// Route возвращает индекс первого сработавшего правила (первое совпадение побеждает) и выход.
// Если ни одно правило не подошло, индекс -1 и выход по умолчанию.
func (f *File) Route(t Target) (int, string) {
	for i, r := range f.Rules {
		if r.Matches(t) {
			return i, r.Outbound
		}
	}
	return -1, f.Default
}
