// Package paths — расположение файлов selfvpn на сервере. Root нужен только тестам:
// на настоящем сервере он пустой, и пути абсолютные.
package paths

import "path/filepath"

const (
	ServiceUser     = "selfvpn"
	LinkUser        = "selfvpn-link"
	MihomoUnit      = "selfvpn-mihomo.service"
	LinkUnitPrefix  = "selfvpn-link@"
	DefaultEtc      = "/etc/selfvpn"
	DefaultLib      = "/usr/local/lib/selfvpn"
	DefaultVar      = "/var/lib/selfvpn"
	DefaultBinLink  = "/usr/local/bin/rulesd"
	DefaultSystemd  = "/etc/systemd/system"
	DefaultLinkHome = "/var/lib/selfvpn-link"
	DefaultHostKey  = "/etc/ssh/ssh_host_ed25519_key.pub"
)

type Paths struct{ Root string }

func (p Paths) abs(path string) string { return filepath.Join(p.Root, path) }

func (p Paths) Etc() string        { return p.abs(DefaultEtc) }
func (p Paths) Rules() string      { return filepath.Join(p.Etc(), "rules.yaml") }
func (p Paths) Node() string       { return filepath.Join(p.Etc(), "node.yaml") }
func (p Paths) Env() string        { return filepath.Join(p.Etc(), "env") }
func (p Paths) Mihomo() string     { return filepath.Join(p.Etc(), "mihomo.yaml") }
func (p Paths) History() string    { return filepath.Join(p.Etc(), "history") }
func (p Paths) Links() string      { return filepath.Join(p.Etc(), "links") }
func (p Paths) Lib() string        { return p.abs(DefaultLib) }
func (p Paths) Releases() string   { return filepath.Join(p.Lib(), "releases") }
func (p Paths) Current() string    { return filepath.Join(p.Lib(), "current") }
func (p Paths) MihomoBin() string  { return filepath.Join(p.Current(), "mihomo") }
func (p Paths) BinLink() string    { return p.abs(DefaultBinLink) }
func (p Paths) Var() string        { return p.abs(DefaultVar) }
func (p Paths) SSHDir() string     { return filepath.Join(p.Var(), ".ssh") }
func (p Paths) LinkKey() string    { return filepath.Join(p.SSHDir(), "link_ed25519") }
func (p Paths) KnownHosts() string { return filepath.Join(p.SSHDir(), "known_hosts") }
func (p Paths) Systemd() string    { return p.abs(DefaultSystemd) }

func (p Paths) LinkHome() string           { return p.abs(DefaultLinkHome) }
func (p Paths) LinkSSHDir() string         { return filepath.Join(p.LinkHome(), ".ssh") }
func (p Paths) AuthorizedKeys() string     { return filepath.Join(p.LinkSSHDir(), "authorized_keys") }
func (p Paths) HostKeyPub() string         { return p.abs(DefaultHostKey) }
func (p Paths) LinkEnv(name string) string { return filepath.Join(p.Links(), name+".env") }
func LinkUnit(name string) string          { return LinkUnitPrefix + name + ".service" }
