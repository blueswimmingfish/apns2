package redis_test

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"

	redisstore "github.com/sideshow/apns2/token/store/redis"
)

func setup(t *testing.T) (*miniredis.Miniredis, *goredis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	return mr, client
}

func TestLoadEmpty(t *testing.T) {
	_, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1")

	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "", bearer)
	assert.Equal(t, int64(0), issuedAt)
}

func TestStoreAndLoad(t *testing.T) {
	_, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1")

	err := s.Store("bearer-xyz", 5000)
	assert.NoError(t, err)

	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "bearer-xyz", bearer)
	assert.Equal(t, int64(5000), issuedAt)
}

func TestStoreOverwrite(t *testing.T) {
	_, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1")

	_ = s.Store("first", 100)
	_ = s.Store("second", 200)

	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "second", bearer)
	assert.Equal(t, int64(200), issuedAt)
}

func TestSeparateKeys(t *testing.T) {
	_, client := setup(t)
	s1 := redisstore.NewStore(client, "teamA", "key1")
	s2 := redisstore.NewStore(client, "teamB", "key2")

	_ = s1.Store("bearer-a", 100)
	_ = s2.Store("bearer-b", 200)

	b1, iat1, _ := s1.Load()
	b2, iat2, _ := s2.Load()
	assert.Equal(t, "bearer-a", b1)
	assert.Equal(t, int64(100), iat1)
	assert.Equal(t, "bearer-b", b2)
	assert.Equal(t, int64(200), iat2)
}

func TestCustomKey(t *testing.T) {
	_, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1", redisstore.WithKey("custom:key"))

	_ = s.Store("bearer-custom", 300)
	bearer, issuedAt, err := s.Load()
	assert.NoError(t, err)
	assert.Equal(t, "bearer-custom", bearer)
	assert.Equal(t, int64(300), issuedAt)
}

func TestTTLIsSet(t *testing.T) {
	mr, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1", redisstore.WithTTL(10*time.Second))

	_ = s.Store("bearer-ttl", 400)

	ttl := mr.TTL("apns2:token:team1:key1")
	assert.True(t, ttl > 0 && ttl <= 10*time.Second, "expected TTL <= 10s, got %v", ttl)
}

func TestLoadAfterRedisDown(t *testing.T) {
	mr, client := setup(t)
	s := redisstore.NewStore(client, "team1", "key1")

	mr.Close()

	bearer, issuedAt, err := s.Load()
	assert.Error(t, err)
	assert.Equal(t, "", bearer)
	assert.Equal(t, int64(0), issuedAt)
}
