// Package fsutil — атомарная запись файлов конфигурации.
package fsutil

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// WriteFileAtomic пишет data во временный файл рядом, выставляет права и подменяет path через rename:
// читатель никогда не увидит наполовину записанный файл. Если group непустая и мы root,
// файл отдаётся этой группе (ошибка выбора группы не фатальна: на хосте без неё остаётся root:root).
func WriteFileAtomic(path string, data []byte, mode os.FileMode, group string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	ChownGroup(name, group)
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// ChownGroup отдаёт файл группе, если мы root и группа существует.
func ChownGroup(path, group string) {
	if group == "" || os.Geteuid() != 0 {
		return
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return
	}
	_ = os.Chown(path, -1, gid)
}

// Lock берёт эксклюзивную advisory-блокировку на файл path (создаёт его). Блокирует,
// пока другой процесс rulesd не отпустит. Возвращает функцию снятия.
func Lock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
