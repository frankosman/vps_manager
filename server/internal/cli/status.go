package cli

import (
	"context"
	"os"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/mihomoapi"
	"github.com/feerichnii/vps_manager/server/internal/paths"
	"github.com/feerichnii/vps_manager/server/internal/rules"
	"github.com/feerichnii/vps_manager/server/internal/sshkeys"
	"github.com/feerichnii/vps_manager/server/internal/system"
)

type mihomoStatus struct {
	Active     bool   `json:"active"`
	Controller bool   `json:"controller"`
	Error      string `json:"controller_error,omitempty"`
}

type linkStatus struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	LocalPort  int    `json:"local_port"`
	RemotePort int    `json:"remote_port"`
	Unit       string `json:"unit"`      // active | inactive | failed | activating | ...
	Listening  bool   `json:"listening"` // локальный конец проброса открыт
	InNode     bool   `json:"in_node"`   // выход описан в node.yaml
	Alive      *bool  `json:"alive"`     // по проверкам mihomo; null — нет данных
	DelayMS    int    `json:"delay_ms"`
}

type memberStatus struct {
	Name    string `json:"name"`
	Alive   *bool  `json:"alive"`
	DelayMS int    `json:"delay_ms"`
}

type groupStatus struct {
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	Now     string         `json:"now,omitempty"`
	Members []memberStatus `json:"members"`
}

type statusResult struct {
	Role       rules.Role    `json:"role"`
	Mihomo     mihomoStatus  `json:"mihomo"`
	Links      []linkStatus  `json:"links"`
	Groups     []groupStatus `json:"groups"`
	Authorized []string      `json:"authorized"`
}

func aliveFrom(p mihomoapi.Proxy, known bool) (*bool, int) {
	if !known || len(p.History) == 0 {
		return nil, 0
	}
	d := p.LastDelay()
	alive := d > 0
	return &alive, d
}

// cmdStatus — состояние узла: служба mihomo, ссылки ssh и группы по данным контроллера mihomo.
func cmdStatus(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"status"}
	}
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	res := statusResult{Role: n.Role, Links: []linkStatus{}, Groups: []groupStatus{}, Authorized: []string{}}
	res.Mihomo.Active = system.IsActive(paths.MihomoUnit)

	var proxies map[string]mihomoapi.Proxy
	cctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if res.Mihomo.Active {
		if proxies, err = ctx.controller(n).Proxies(cctx); err != nil {
			res.Mihomo.Error = err.Error()
			proxies = nil
		} else {
			res.Mihomo.Controller = true
		}
	}

	for _, name := range linkEnvNames(ctx) {
		env, err := readLinkEnv(ctx, name)
		if err != nil {
			return nil, apperr.Wrap(apperr.Internal, "файл ссылки "+name+" повреждён", err)
		}
		out, _ := system.Systemctl("is-active", paths.LinkUnit(name))
		ls := linkStatus{
			Name: name, Host: env.Host, Port: env.Port, User: env.User,
			LocalPort: env.LocalPort, RemotePort: env.RemotePort,
			Unit: trimState(out), Listening: waitListen(env.LocalPort, 0),
			InNode: n.Find(name) != nil,
		}
		p, ok := proxies[name]
		ls.Alive, ls.DelayMS = aliveFrom(p, ok)
		res.Links = append(res.Links, ls)
	}

	for _, o := range n.Outbounds {
		if !o.IsGroup() {
			continue
		}
		g := groupStatus{Name: o.Name, Type: o.Type, Members: []memberStatus{}}
		if gp, ok := proxies[o.Name]; ok {
			g.Now = gp.Now
		}
		for _, m := range o.Members {
			mp, ok := proxies[m]
			ms := memberStatus{Name: m}
			ms.Alive, ms.DelayMS = aliveFrom(mp, ok)
			g.Members = append(g.Members, ms)
		}
		res.Groups = append(res.Groups, g)
	}

	if n.Role == rules.RoleEgress {
		if data, err := os.ReadFile(ctx.Paths.AuthorizedKeys()); err == nil {
			res.Authorized = sshkeys.AuthorizedNames(data)
		}
	}
	return res, nil
}

func trimState(out []byte) string {
	s := string(out)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	if s == "" {
		return "unknown"
	}
	return s
}
