// Package envfile читает файл переменных в формате systemd EnvironmentFile (KEY=VALUE).
package envfile

import (
	"errors"
	"os"
	"strings"
)

// Load читает файл; отсутствующий файл — пустой набор.
func Load(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(string(data)), nil
}

// Parse разбирает строки KEY=VALUE; пустые строки и # игнорируются, значение может быть в кавычках.
func Parse(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// Getter возвращает функцию поиска: сначала файл, затем окружение процесса.
func Getter(file map[string]string, fallback func(string) string) func(string) string {
	return func(k string) string {
		if v, ok := file[k]; ok {
			return v
		}
		if fallback != nil {
			return fallback(k)
		}
		return ""
	}
}
