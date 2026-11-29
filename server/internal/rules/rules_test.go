package rules

import (
	"path/filepath"
	"strings"
	"testing"
)

var allowed = []string{OutDirect, "proxy", "egress"}

func TestValidateRejectsUnknownOutbound(t *testing.T) {
	f := Seed(RoleIngress, OutDirect)
	f.Rules = append(f.Rules, Rule{Match: MatchDomainSuffix, Value: "example.com", Outbound: "nope"})
	if err := Validate(f, allowed); err == nil {
		t.Fatal("выход, которого нет в node.yaml, должен отвергаться")
	}
}

func TestValidateNormalizesAndRejectsDuplicates(t *testing.T) {
	f := Seed(RoleEgress, OutDirect)
	f.Rules = []Rule{
		{Match: MatchDomainSuffix, Value: " Example.COM. ", Outbound: "proxy"},
		{Match: MatchDomainSuffix, Value: "example.com", Outbound: "proxy"},
	}
	if err := Validate(f, allowed); err == nil {
		t.Fatal("ожидался дубликат после нормализации")
	}
	if got := f.Rules[0].Value; got != "example.com" {
		t.Fatalf("нормализация: %q", got)
	}
}

func TestValidateRejectsBadValue(t *testing.T) {
	f := Seed(RoleEgress, OutDirect)
	f.Rules = []Rule{{Match: MatchDomain, Value: "bad host", Outbound: OutDirect}}
	if err := Validate(f, allowed); err == nil {
		t.Fatal("ожидалась ошибка значения с пробелом")
	}
}

func TestLoadSeedsWhenMissingAndRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	f, err := Load(path, RoleEgress, allowed, OutDirect)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Rules) != 0 || f.Default != OutDirect {
		t.Fatalf("стартовый набор: %d правил, default %q", len(f.Rules), f.Default)
	}
	f.Rules = append(f.Rules, Rule{Match: MatchDomain, Value: "example.org", Outbound: OutDirect})
	if err := Save(path, f, allowed); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path, RoleEgress, allowed, OutDirect)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Rules) != len(f.Rules) {
		t.Fatalf("после round-trip %d правил, want %d", len(again.Rules), len(f.Rules))
	}
}

func TestLoadRejectsRoleMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := Save(path, Seed(RoleEgress, OutDirect), allowed); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, RoleIngress, allowed, OutDirect); err == nil {
		t.Fatal("ожидалась ошибка роли")
	}
}

func TestNormalizeStripsWildcardAndLeadingDot(t *testing.T) {
	for in, want := range map[string]string{
		".ru":           "ru",
		"*.ru":          "ru",
		" *.Yandex.RU.": "yandex.ru",
		"..ru":          "ru",
	} {
		if got := NormalizeValue(in); got != want {
			t.Errorf("NormalizeValue(%q) = %q, want %q", in, got, want)
		}
	}
}

// Значение попадает в строку правила mihomo через запятую — запятая и прочее
// не должны пройти, иначе можно дописать в правило свою цель/параметры.
func TestValidateRejectsInjection(t *testing.T) {
	for _, v := range []string{
		"evil.com,REJECT",
		"evil.com,proxy",
		"a.com\nMATCH,DIRECT",
		"a..com",
		"-a.com",
		"a-.com",
		"пример.рф",
		"a.com#x",
		"a com",
		"host:443",
		"a/b",
		strings.Repeat("a", 64) + ".com",
	} {
		f := Seed(RoleEgress, OutDirect)
		f.Rules = []Rule{{Match: MatchDomainSuffix, Value: v, Outbound: OutDirect}}
		if err := Validate(f, allowed); err == nil {
			t.Errorf("значение %q должно быть отклонено", v)
		}
	}
}

func TestValidateAcceptsRealDomains(t *testing.T) {
	for _, v := range []string{"ru", "example.com", "xn--e1afmkfd.xn--p1ai", "_dmarc.example.org", "a-b.c0.io"} {
		f := Seed(RoleEgress, OutDirect)
		f.Rules = []Rule{{Match: MatchDomainSuffix, Value: v, Outbound: OutDirect}}
		if err := Validate(f, allowed); err != nil {
			t.Errorf("значение %q должно проходить: %v", v, err)
		}
	}
}

func TestCIDRNormalizeAndValidate(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.0/24": "203.0.113.0/24",
		" 10.1.2.3/8 ":   "10.0.0.0/8",
		"1.2.3.4":        "1.2.3.4/32",
		"2001:db8::1/32": "2001:db8::/32",
		"2001:db8::1":    "2001:db8::1/128",
		"::ffff:1.2.3.4": "1.2.3.4/32",
	} {
		f := Seed(RoleEgress, OutDirect)
		f.Rules = []Rule{{Match: MatchIPCIDR, Value: in, Outbound: OutDirect}}
		if err := Validate(f, allowed); err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := f.Rules[0].Value; got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"1.2.3.0/33", "1.2.3/24", "example.com", "1.2.3.0/24,REJECT", "fe80::1%eth0/64", ""} {
		f := Seed(RoleEgress, OutDirect)
		f.Rules = []Rule{{Match: MatchIPCIDR, Value: bad, Outbound: OutDirect}}
		if err := Validate(f, allowed); err == nil {
			t.Errorf("CIDR %q должен быть отклонён", bad)
		}
	}
}

func TestCIDRDuplicateAfterNormalize(t *testing.T) {
	f := Seed(RoleEgress, OutDirect)
	f.Rules = []Rule{
		{Match: MatchIPCIDR, Value: "10.0.0.0/8", Outbound: OutDirect},
		{Match: MatchIPCIDR, Value: "10.9.9.9/8", Outbound: OutDirect},
	}
	if err := Validate(f, allowed); err == nil {
		t.Fatal("10.9.9.9/8 и 10.0.0.0/8 — одна сеть, ожидался дубликат")
	}
}
