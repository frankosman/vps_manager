// Package system — вызовы внешних программ (systemctl, ssh-keygen и др.) с таймаутом.
// Программы ищутся через PATH: тесты подкладывают заглушки.
package system

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const defaultTimeout = 60 * time.Second

// Run запускает программу и возвращает объединённый stdout+stderr.
func Run(name string, args ...string) ([]byte, error) {
	return RunAs("", name, args...)
}

// RunAs запускает программу от имени пользователя (через runuser, если user непуст).
func RunAs(user, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	if user != "" {
		args = append([]string{"-u", user, "--", name}, args...)
		name = "runuser"
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Systemctl запускает systemctl.
func Systemctl(args ...string) ([]byte, error) { return Run("systemctl", args...) }

// IsActive — unit активен (systemctl is-active).
func IsActive(unit string) bool {
	out, err := Systemctl("is-active", unit)
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

// Tail укорачивает вывод программы до последних ~800 символов для сообщений об ошибках.
func Tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 800 {
		s = "..." + s[len(s)-800:]
	}
	return s
}
