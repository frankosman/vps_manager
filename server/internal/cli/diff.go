package cli

import (
	"errors"
	"os"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/apply"
	"github.com/feerichnii/vps_manager/server/internal/render"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

type defaultChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type diffResult struct {
	Pending              bool           `json:"pending"`
	RulesRevision        string         `json:"rules_revision"`
	AppliedRulesRevision string         `json:"applied_rules_revision"`
	NodeChanged          bool           `json:"node_changed"`
	ChangesKnown         bool           `json:"changes_known"`
	Default              *defaultChange `json:"default"`
	Added                []rules.Rule   `json:"added"`
	Removed              []rules.Rule   `json:"removed"`
	Reordered            bool           `json:"reordered"`
}

// cmdDiff сравнивает rules.yaml с тем, из чего собран работающий mihomo.yaml.
func cmdDiff(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"diff не принимает аргументов"}
	}
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	f, err := readRules(ctx, n)
	if err != nil {
		return nil, err
	}
	curRev, err := rules.Revision(f)
	if err != nil {
		return nil, apperr.From(err)
	}
	nodeRev, err := n.Revision()
	if err != nil {
		return nil, apperr.From(err)
	}

	res := diffResult{RulesRevision: curRev, Added: []rules.Rule{}, Removed: []rules.Rule{}}
	cfg, err := os.ReadFile(ctx.Paths.Mihomo())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, apperr.Wrap(apperr.Internal, "не удалось прочитать mihomo.yaml", err)
	}
	appliedRules, appliedNode := render.Revisions(cfg)
	res.AppliedRulesRevision = appliedRules
	res.NodeChanged = appliedNode != nodeRev
	res.Pending = appliedRules != curRev || res.NodeChanged

	var old *rules.File
	switch {
	case len(cfg) == 0:
		old = &rules.File{Default: ""}
		res.ChangesKnown = true
	default:
		if prev, ok := apply.FindByRevision(ctx.Paths.History(), appliedRules); ok {
			old, res.ChangesKnown = prev, true
		}
	}
	if old != nil {
		fillDiff(&res, old, f)
	}
	return res, nil
}

func fillDiff(res *diffResult, old, cur *rules.File) {
	if len(old.Rules) == 0 && old.Default == "" {
		res.Added = append(res.Added, cur.Rules...)
		res.Default = &defaultChange{From: "", To: cur.Default}
		return
	}
	if old.Default != cur.Default {
		res.Default = &defaultChange{From: old.Default, To: cur.Default}
	}
	inOld := map[rules.Rule]int{}
	for _, r := range old.Rules {
		inOld[r]++
	}
	inCur := map[rules.Rule]int{}
	for _, r := range cur.Rules {
		inCur[r]++
	}
	for _, r := range cur.Rules {
		if inOld[r] == 0 {
			res.Added = append(res.Added, r)
		}
	}
	for _, r := range old.Rules {
		if inCur[r] == 0 {
			res.Removed = append(res.Removed, r)
		}
	}
	if len(res.Added) == 0 && len(res.Removed) == 0 && len(old.Rules) == len(cur.Rules) {
		for i := range cur.Rules {
			if cur.Rules[i] != old.Rules[i] {
				res.Reordered = true
				break
			}
		}
	}
}
