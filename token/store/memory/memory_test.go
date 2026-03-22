package memory_test

import (
	"testing"

	"github.com/sideshow/apns2/token/store/memory"
	"github.com/stretchr/testify/assert"
)

func TestLoadEmpty(t *testing.T) {
	s := &memory.Store{}
	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "", bearer)
	assert.Equal(t, int64(0), issuedAt)
}

func TestStoreAndLoad(t *testing.T) {
	s := &memory.Store{}
	err := s.Store("bearer-abc", 1000)
	assert.NoError(t, err)

	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "bearer-abc", bearer)
	assert.Equal(t, int64(1000), issuedAt)
}

func TestStoreOverwrite(t *testing.T) {
	s := &memory.Store{}
	_ = s.Store("first", 100)
	_ = s.Store("second", 200)

	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "second", bearer)
	assert.Equal(t, int64(200), issuedAt)
}
