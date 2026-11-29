// Package units — systemd-юниты selfvpn, вшитые в бинарь rulesd.
package units

import _ "embed"

//go:embed selfvpn-mihomo.service
var Mihomo []byte

//go:embed selfvpn-link@.service
var Link []byte

const (
	MihomoName = "selfvpn-mihomo.service"
	LinkName   = "selfvpn-link@.service"
)
