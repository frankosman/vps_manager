package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/feerichnii/vps_manager/server/internal/apperr"
	"github.com/feerichnii/vps_manager/server/internal/node"
	"github.com/feerichnii/vps_manager/server/internal/rules"
)

type nodeShowResult struct {
	Revision string `json:"revision"`
	*node.Node
}

type nodeSetResult struct {
	Revision string `json:"revision"`
	Changed  bool   `json:"changed"`
}

func dispatchNode(ctx *Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, usageError{"node: нужна подкоманда (show, set)"}
	}
	switch args[0] {
	case "show":
		return cmdNodeShow(ctx, args[1:])
	case "set":
		return cmdNodeSet(ctx, args[1:])
	}
	return nil, usageError{fmt.Sprintf("node: неизвестная подкоманда %q", args[0])}
}

func cmdNodeShow(ctx *Context, args []string) (any, error) {
	if len(args) != 0 {
		return nil, usageError{"node show не принимает аргументов"}
	}
	n, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	rev, err := n.Revision()
	if err != nil {
		return nil, apperr.From(err)
	}
	return nodeShowResult{Revision: rev, Node: n}, nil
}

// newFlags создаёт FlagSet, который не печатает в stderr сам: ошибки идут в JSON.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func cmdNodeSet(ctx *Context, args []string) (any, error) {
	fs := newFlags("node set")
	file := fs.String("file", "", "YAML или JSON с новым описанием узла")
	ifRev := fs.String("if-revision", "", "ревизия node.yaml, на которой основаны правки")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *file == "" {
		return nil, usageError{"node set --file F [--if-revision REV]"}
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "не удалось прочитать --file", err)
	}
	next, err := node.Parse(data)
	if err != nil {
		return nil, apperr.Wrap(apperr.Validation, "node.yaml не проходит проверку", err)
	}

	unlock, err := ctx.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	cur, err := loadNode(ctx)
	if err != nil {
		return nil, err
	}
	curRev, err := cur.Revision()
	if err != nil {
		return nil, apperr.From(err)
	}
	if *ifRev != "" && *ifRev != curRev {
		return nil, apperr.New(apperr.RevisionConflict, "node.yaml изменился с момента чтения").WithDetail("текущая ревизия " + curRev)
	}
	if next.Role != cur.Role {
		return nil, apperr.Newf(apperr.Validation, "роль узла менять нельзя (%s → %s)", cur.Role, next.Role)
	}
	if err := checkRulesAgainst(ctx, next); err != nil {
		return nil, err
	}
	nextRev, err := next.Revision()
	if err != nil {
		return nil, apperr.From(err)
	}
	if nextRev == curRev {
		return nodeSetResult{Revision: curRev}, nil
	}
	if err := node.Save(ctx.Paths.Node(), next); err != nil {
		return nil, apperr.Wrap(apperr.Internal, "не удалось записать node.yaml", err)
	}
	return nodeSetResult{Revision: nextRev, Changed: true}, nil
}

// checkRulesAgainst убеждается, что действующие правила не ссылаются на выходы, которых новый узел лишился.
func checkRulesAgainst(ctx *Context, n *node.Node) error {
	_, err := rules.Read(ctx.Paths.Rules(), n.Names())
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return apperr.Wrap(apperr.Validation, "новые выходы ломают rules.yaml", err)
}
