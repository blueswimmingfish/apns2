package token_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/sideshow/apns2/token"
	"github.com/stretchr/testify/assert"
)

// AuthToken

func TestValidTokenFromP8File(t *testing.T) {
	_, err := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	assert.NoError(t, err)
}

func TestValidTokenFromP8Bytes(t *testing.T) {
	bytes, _ := os.ReadFile("_fixtures/authkey-valid.p8")
	_, err := token.AuthKeyFromBytes(bytes)
	assert.NoError(t, err)
}

func TestNoSuchFileP8File(t *testing.T) {
	token, err := token.AuthKeyFromFile("")
	assert.Equal(t, errors.New("open : no such file or directory").Error(), err.Error())
	assert.Nil(t, token)
}

func TestInvalidP8File(t *testing.T) {
	_, err := token.AuthKeyFromFile("_fixtures/authkey-invalid.p8")
	assert.Error(t, err)
}

func TestInvalidPKCS8P8File(t *testing.T) {
	_, err := token.AuthKeyFromFile("_fixtures/authkey-invalid-pkcs8.p8")
	assert.Error(t, err)
}

func TestInvalidECDSAP8File(t *testing.T) {
	_, err := token.AuthKeyFromFile("_fixtures/authkey-invalid-ecdsa.p8")
	assert.Error(t, err)
}

// Expiry & Generation

func TestExpired(t *testing.T) {
	token := &token.Token{}
	assert.True(t, token.Expired())
}

func TestNotExpired(t *testing.T) {
	token := &token.Token{
		IssuedAt: time.Now().Unix(),
	}
	assert.False(t, token.Expired())
}

func TestExpiresBeforeAnHour(t *testing.T) {
	token := &token.Token{
		IssuedAt: time.Now().Add(-50 * time.Minute).Unix(),
	}
	assert.True(t, token.Expired())
}

func TestGenerateIfExpired(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	token := &token.Token{
		AuthKey: authKey,
	}
	token.GenerateIfExpired()
	assert.Equal(t, time.Now().Unix(), token.IssuedAt)
}

func TestGenerateWithNoAuthKey(t *testing.T) {
	token := &token.Token{}
	bool, err := token.Generate()
	assert.False(t, bool)
	assert.Error(t, err)
}

func TestGenerateWithInvalidAuthKey(t *testing.T) {
	pubkeyCurve := elliptic.P521()
	privatekey, _ := ecdsa.GenerateKey(pubkeyCurve, rand.Reader)
	token := &token.Token{
		AuthKey: privatekey,
	}
	bool, err := token.Generate()
	assert.False(t, bool)
	assert.Error(t, err)
}

// TokenStore integration tests

// mockStore is a test double for token.TokenStore.
type mockStore struct {
	bearer   string
	issuedAt int64
	loadErr  error
	storeErr error
	stored   bool
}

func (m *mockStore) Load() (string, int64, error) {
	if m.loadErr != nil {
		return "", 0, m.loadErr
	}
	return m.bearer, m.issuedAt, nil
}

func (m *mockStore) Store(bearer string, issuedAt int64) error {
	if m.storeErr != nil {
		return m.storeErr
	}
	m.bearer = bearer
	m.issuedAt = issuedAt
	m.stored = true
	return nil
}

func TestGenerateIfExpiredUsesStoreValue(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	store := &mockStore{
		bearer:   "cached-bearer",
		issuedAt: time.Now().Unix(),
	}
	tok := &token.Token{
		AuthKey: authKey,
		Store:   store,
	}
	bearer := tok.GenerateIfExpired()
	assert.Equal(t, "cached-bearer", bearer)
	// No new token was generated, so store should not have been written to
	assert.False(t, store.stored)
}

func TestGenerateIfExpiredFallsBackOnStoreError(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	store := &mockStore{
		loadErr: fmt.Errorf("redis connection refused"),
	}
	tok := &token.Token{
		AuthKey: authKey,
		Store:   store,
	}
	bearer := tok.GenerateIfExpired()
	assert.NotEmpty(t, bearer)
	assert.Equal(t, time.Now().Unix(), tok.IssuedAt)
	// After generating, it should persist to the store
	assert.True(t, store.stored)
}

func TestGenerateIfExpiredPersistsToStore(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	store := &mockStore{} // empty store, will trigger generation
	tok := &token.Token{
		AuthKey: authKey,
		Store:   store,
	}
	bearer := tok.GenerateIfExpired()
	assert.NotEmpty(t, bearer)
	assert.True(t, store.stored)
	assert.Equal(t, bearer, store.bearer)
	assert.Equal(t, tok.IssuedAt, store.issuedAt)
}

func TestGenerateIfExpiredWithNilStore(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	tok := &token.Token{
		AuthKey: authKey,
	}
	bearer := tok.GenerateIfExpired()
	assert.NotEmpty(t, bearer)
	assert.Equal(t, time.Now().Unix(), tok.IssuedAt)
}

func TestGenerateIfExpiredStoreExpiredToken(t *testing.T) {
	authKey, _ := token.AuthKeyFromFile("_fixtures/authkey-valid.p8")
	// Store returns an expired token
	store := &mockStore{
		bearer:   "old-bearer",
		issuedAt: time.Now().Add(-60 * time.Minute).Unix(),
	}
	tok := &token.Token{
		AuthKey: authKey,
		Store:   store,
	}
	bearer := tok.GenerateIfExpired()
	assert.NotEqual(t, "old-bearer", bearer)
	assert.NotEmpty(t, bearer)
	// Should have persisted the new token
	assert.True(t, store.stored)
}
