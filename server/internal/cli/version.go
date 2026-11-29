package cli

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"time"
)

type versionResult struct {
	API       int    `json:"api"`
	Rulesd    string `json:"rulesd"`
	Mihomo    string `json:"mihomo"`
	Installed bool   `json:"installed"`
	Role      string `json:"role"`
}

var mihomoVer = regexp.MustCompile(`\bv\d+\.\d+\.\d+\S*`)

func cmdVersion(ctx *Context, _ []string) (any, error) {
	res := versionResult{API: APIVersion, Rulesd: ctx.Env.Version}
	if _, err := os.Lstat(ctx.Paths.Current()); err == nil {
		res.Installed = true
	}
	res.Mihomo = mihomoVersion(ctx.Paths.MihomoBin())
	res.Role = string(detectRole(ctx))
	return res, nil
}

// mihomoVersion запускает `mihomo -v`; если бинаря нет или он не отвечает — пустая строка.
func mihomoVersion(bin string) string {
	if _, err := os.Stat(bin); err != nil {
		return ""
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, bin, "-v").Output()
	if err != nil {
		return ""
	}
	return mihomoVer.FindString(string(out))
}
