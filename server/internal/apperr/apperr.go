// Package apperr — типизированные ошибки rulesd с кодами из контракта CLI (api: 1).
package apperr

import (
	"errors"
	"fmt"
)

const (
	NotInstalled           = "not_installed"
	APIMismatch            = "api_mismatch"
	Validation             = "validation"
	RevisionConflict       = "revision_conflict"
	MihomoCheckFailed      = "mihomo_check_failed"
	ReloadFailedRolledBack = "reload_failed_rolled_back"
	ReloadFailedDown       = "reload_failed_down"
	LinkUnreachable        = "link_unreachable"
	Permission             = "permission"
	Internal               = "internal"
)

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Message
	}
	return e.Message + ": " + e.Detail
}

func New(code, msg string) *Error { return &Error{Code: code, Message: msg} }

func Newf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Wrap добавляет текст исходной ошибки в Detail.
func Wrap(code, msg string, err error) *Error {
	e := &Error{Code: code, Message: msg}
	if err != nil {
		e.Detail = err.Error()
	}
	return e
}

// WithDetail возвращает копию ошибки с подробностями.
func (e *Error) WithDetail(d string) *Error {
	c := *e
	c.Detail = d
	return &c
}

// From приводит любую ошибку к *Error; неизвестные становятся internal.
func From(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: Internal, Message: err.Error()}
}
