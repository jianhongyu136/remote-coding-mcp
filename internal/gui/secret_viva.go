package gui

import (
	"errors"
	"strings"

	"github.com/vivaui/viva/app"

	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
)

const secretServiceName = "remote-coding-mcp"

// VivaSecretStore 将 Viva 的 OS 系统凭据库（Keychain / Windows Credential Manager / Secret Service）
// 适配为 secretstore.Store，严格区分缺失（ErrNotFound）、锁定/拒绝（ErrLocked）和不可用（ErrUnavailable）。
type VivaSecretStore struct{}

func NewVivaSecretStore() *VivaSecretStore {
	return &VivaSecretStore{}
}

func (s *VivaSecretStore) Get(key string) (string, error) {
	b, err := app.LoadSecret(secretServiceName, key)
	if err != nil {
		return "", mapVivaSecretErr(err)
	}
	return string(b), nil
}

func (s *VivaSecretStore) Set(key, value string) error {
	if err := app.StoreSecret(secretServiceName, key, []byte(value)); err != nil {
		return mapVivaSecretErr(err)
	}
	return nil
}

func (s *VivaSecretStore) Delete(key string) error {
	if err := app.DeleteSecret(secretServiceName, key); err != nil {
		return mapVivaSecretErr(err)
	}
	return nil
}

func mapVivaSecretErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, app.ErrSecretNotFound):
		return secretstore.ErrNotFound
	case errors.Is(err, app.ErrSecretStoreUnavailable):
		return secretstore.ErrUnavailable
	case errors.Is(err, app.ErrPermissionDenied):
		return secretstore.ErrLocked
	default:
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "lock") || strings.Contains(msg, "denied") || strings.Contains(msg, "auth") {
			return secretstore.ErrLocked
		}
		return err
	}
}
