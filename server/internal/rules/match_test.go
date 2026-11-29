package rules

import "testing"

func TestParseTarget(t *testing.T) {
	cases := map[string]struct {
		host string
		ip   bool
		bad  bool
	}{
		"Example.COM":       {host: "example.com"},
		"example.com.:443":  {host: "example.com"},
		"1.2.3.4":           {host: "1.2.3.4", ip: true},
		"1.2.3.4:80":        {host: "1.2.3.4", ip: true},
		"[2001:db8::1]:443": {host: "2001:db8::1", ip: true},
		"::ffff:1.2.3.4":    {host: "::ffff:1.2.3.4", ip: true},
		"":                  {bad: true},
		"bad host":          {bad: true},
		"evil.com,REJECT":   {bad: true},
	}
	for in, want := range cases {
		got, err := ParseTarget(in)
		if want.bad {
			if err == nil {
				t.Errorf("%q: ожидалась ошибка", in)
			}
			continue
		}
		if err != nil || got.Host != want.host || got.IsIP() != want.ip {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
}

func TestRouteFirstMatchWins(t *testing.T) {
	f := &File{Role: RoleIngress, Default: "egress", Rules: []Rule{
		{Match: MatchDomain, Value: "a.example.com", Outbound: "one"},
		{Match: MatchDomainSuffix, Value: "example.com", Outbound: "two"},
		{Match: MatchIPCIDR, Value: "10.0.0.0/8", Outbound: "three"},
	}}
	for target, want := range map[string]struct {
		idx int
		out string
	}{
		"a.example.com":   {0, "one"},
		"b.example.com":   {1, "two"},
		"example.com":     {1, "two"},
		"example.org":     {-1, "egress"},
		"10.1.2.3":        {2, "three"},
		"::ffff:10.1.2.3": {2, "three"},
		"11.1.2.3":        {-1, "egress"},
	} {
		tg, err := ParseTarget(target)
		if err != nil {
			t.Fatal(err)
		}
		if idx, out := f.Route(tg); idx != want.idx || out != want.out {
			t.Errorf("%s: %d %s, want %d %s", target, idx, out, want.idx, want.out)
		}
	}
}
