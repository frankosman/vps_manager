// rulesd — управление маршрутизацией узла selfvpn (ingress/egress): CLI с JSON-ответами.
package main

import (
	"os"

	"github.com/feerichnii/vps_manager/server/internal/cli"
)

// version подставляется при сборке: -ldflags "-X main.version=v0.3.0".
var version = "dev"

func main() {
	os.Exit(cli.Main(os.Args[1:], cli.Env{Version: version}))
}
