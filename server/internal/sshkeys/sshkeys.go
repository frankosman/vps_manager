// Package sshkeys — разбор и проверка публичных ключей, authorized_keys и known_hosts для ссылок selfvpn.
// Всё, что попадает в эти файлы из внешнего ввода, проходит здесь строгую проверку.
package sshkeys

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

const (
	TypeEd25519 = "ssh-ed25519"
	commentTag  = "link:"
)

var (
	hostKeyTypes = []string{TypeEd25519, "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}
	nameRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	hostRE       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	userRE       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

func ValidName(name string) bool { return nameRE.MatchString(name) }
func ValidUser(user string) bool { return userRE.MatchString(user) }

// ValidHost принимает имя хоста или IP-адрес; всё остальное (пробелы, @, ведущий «-») отвергается.
func ValidHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return hostRE.MatchString(host)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// blobType читает имя типа из бинарного представления ключа.
func blobType(blob []byte) (string, []byte, error) {
	if len(blob) < 4 {
		return "", nil, errors.New("ключ слишком короткий")
	}
	n := binary.BigEndian.Uint32(blob)
	if n == 0 || n > 64 || int(n) > len(blob)-4 {
		return "", nil, errors.New("повреждённый ключ")
	}
	return string(blob[4 : 4+n]), blob[4+n:], nil
}

func parseKey(typ, b64 string, allowed []string) (string, error) {
	if !contains(allowed, typ) {
		return "", fmt.Errorf("тип ключа %q не поддерживается", typ)
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", errors.New("ключ не является корректным base64")
	}
	inner, rest, err := blobType(blob)
	if err != nil {
		return "", err
	}
	if inner != typ {
		return "", fmt.Errorf("тип ключа в данных %q не совпадает с заявленным %q", inner, typ)
	}
	if typ == TypeEd25519 && (len(rest) != 4+32 || binary.BigEndian.Uint32(rest) != 32) {
		return "", errors.New("ed25519-ключ имеет неверную длину")
	}
	return typ + " " + b64, nil
}

// ParsePublicKey разбирает «ssh-ed25519 BASE64 [комментарий]». Комментарий отбрасывается,
// опции (command=, from=, ...) не допускаются. Возвращает «тип base64».
func ParsePublicKey(s string) (string, error) {
	fields := strings.Fields(s)
	if len(fields) < 2 || len(fields) > 3 {
		return "", errors.New("ожидалось «ssh-ed25519 КЛЮЧ [комментарий]»")
	}
	return parseKey(fields[0], fields[1], []string{TypeEd25519})
}

// ParseHostKey разбирает публичный ключ сервера: «тип base64» или «хост тип base64 ...» (формат known_hosts).
func ParseHostKey(s string) (string, error) {
	fields := strings.Fields(s)
	if len(fields) >= 2 && contains(hostKeyTypes, fields[0]) {
		return parseKey(fields[0], fields[1], hostKeyTypes)
	}
	if len(fields) >= 3 && contains(hostKeyTypes, fields[1]) {
		return parseKey(fields[1], fields[2], hostKeyTypes)
	}
	return "", errors.New("не найден публичный ключ сервера (ожидалось «ssh-ed25519 КЛЮЧ»)")
}

// Fingerprint — отпечаток SHA256 в том же виде, что показывает ssh-keygen -l.
func Fingerprint(key string) string {
	fields := strings.Fields(key)
	if len(fields) < 2 {
		return ""
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// AuthorizedLine — строка authorized_keys: только проброс на один loopback-порт и больше ничего.
func AuthorizedLine(name, key string, socksPort int) string {
	return fmt.Sprintf(`restrict,port-forwarding,permitopen="127.0.0.1:%d" %s %s%s`, socksPort, key, commentTag, name)
}

func lineName(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", false
	}
	last := fields[len(fields)-1]
	if !strings.HasPrefix(last, commentTag) {
		return "", false
	}
	return strings.TrimPrefix(last, commentTag), true
}

func splitLines(content []byte) []string {
	s := strings.TrimRight(string(content), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func join(lines []string) []byte {
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// UpsertAuthorized добавляет строку ссылки или заменяет прежнюю с тем же именем; чужие строки не трогает.
func UpsertAuthorized(content []byte, name, line string) ([]byte, bool) {
	var out []string
	found := false
	changed := false
	for _, l := range splitLines(content) {
		if n, ok := lineName(l); ok && n == name {
			if found {
				changed = true
				continue
			}
			found = true
			if l != line {
				changed = true
			}
			out = append(out, line)
			continue
		}
		out = append(out, l)
	}
	if !found {
		out = append(out, line)
		changed = true
	}
	return join(out), changed
}

// RemoveAuthorized убирает строки ссылки name.
func RemoveAuthorized(content []byte, name string) ([]byte, bool) {
	var out []string
	changed := false
	for _, l := range splitLines(content) {
		if n, ok := lineName(l); ok && n == name {
			changed = true
			continue
		}
		out = append(out, l)
	}
	return join(out), changed
}

// AuthorizedNames — имена ссылок, которым выдан доступ.
func AuthorizedNames(content []byte) []string {
	names := []string{}
	for _, l := range splitLines(content) {
		if n, ok := lineName(l); ok {
			names = append(names, n)
		}
	}
	return names
}

// HostPattern — запись хоста в known_hosts: [host]:port для нестандартного порта.
func HostPattern(host string, port int) string {
	if port == 22 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

// UpsertKnownHost закрепляет единственный ключ для pattern; прежние строки этого хоста заменяются.
func UpsertKnownHost(content []byte, pattern, key string) ([]byte, bool) {
	want := pattern + " " + key
	var out []string
	changed := false
	found := false
	for _, l := range splitLines(content) {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == pattern {
			if found || l != want {
				changed = true
			}
			if !found {
				out = append(out, want)
			}
			found = true
			continue
		}
		out = append(out, l)
	}
	if !found {
		out = append(out, want)
		changed = true
	}
	return join(out), changed
}

// RemoveKnownHost убирает записи хоста.
func RemoveKnownHost(content []byte, pattern string) ([]byte, bool) {
	var out []string
	changed := false
	for _, l := range splitLines(content) {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == pattern {
			changed = true
			continue
		}
		out = append(out, l)
	}
	return join(out), changed
}
