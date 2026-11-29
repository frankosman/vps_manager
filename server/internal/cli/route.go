package cli

import (
	"context"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/mihomoapi"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

type routeMatch struct {
	Index int        `json:"index"` // с нуля, как в rules show
	Rule  rules.Rule `json:"rule"`
}

type routeResult struct {
	Target        string      `json:"target"`
	Kind          string      `json:"kind"`  // domain | ip
	Match         *routeMatch `json:"match"` // null: сработал default
	Outbound      string      `json:"outbound"`
	Resolved      string      `json:"resolved,omitempty"` // конечный выход, если outbound — группа
	ResolvedError string      `json:"resolved_error,omitempty"`
}

// controller создаёт клиент external-controller из node.yaml и MIHOMO_SECRET.
func (c *Context) controller(n *node.Node) *mihomoapi.Client {
	return &mihomoapi.Client{Port: n.ControllerPort, Secret: c.getenv("MIHOMO_SECRET")}
}

func cmdRoute(ctx *Context, args []string) (any, error) {
	if len(args) != 1 {
		return nil, usageError{"route HOST_OR_IP[:PORT]"}
	}
	t, err := rules.ParseTarget(args[0])
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "цель не разобрана", err)
	}
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	f, err := readRules(ctx, n)
	if err != nil {
		return nil, err
	}

	res := routeResult{Target: t.Host, Kind: "domain"}
	if t.IsIP() {
		res.Kind = "ip"
	}
	idx, out := f.Route(t)
	res.Outbound = out
	if idx >= 0 {
		res.Match = &routeMatch{Index: idx, Rule: f.Rules[idx]}
	}

	switch o := n.Find(out); {
	case out == node.Direct:
		res.Resolved = node.Direct
	case o != nil && o.IsGroup():
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		proxies, err := ctx.controller(n).Proxies(cctx)
		if err != nil {
			res.ResolvedError = "mihomo не отвечает: " + err.Error()
		} else {
			res.Resolved = mihomoapi.Resolve(proxies, out)
		}
	default:
		res.Resolved = out
	}
	return res, nil
}
