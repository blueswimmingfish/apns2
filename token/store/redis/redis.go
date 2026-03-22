package redis

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sideshow/apns2/token"
)

const defaultPrefix = "apns2:token"

// tokenData is the struct stored in Redis as a hash.
type tokenData struct {
	Bearer   string `redis:"bearer"`
	IssuedAt int64  `redis:"issued_at"`
}

// Store is a Redis-backed TokenStore. It stores the bearer token and
// issued-at timestamp as a Redis hash, allowing multiple application
// instances to share a single APNs JWT.
type Store struct {
	client *redis.Client
	key    string
	ttl    time.Duration
}

// Option configures a Redis Store.
type Option func(*Store)

// WithKey overrides the default Redis key.
func WithKey(key string) Option {
	return func(s *Store) {
		s.key = key
	}
}

// WithTTL overrides the default TTL for the Redis hash.
func WithTTL(ttl time.Duration) Option {
	return func(s *Store) {
		s.ttl = ttl
	}
}

// NewStore creates a Redis-backed TokenStore. The teamID and keyID are
// used to build the default Redis key: "apns2:token:<teamID>:<keyID>".
func NewStore(client *redis.Client, teamID, keyID string, opts ...Option) *Store {
	s := &Store{
		client: client,
		key:    fmt.Sprintf("%s:%s:%s", defaultPrefix, teamID, keyID),
		ttl:    time.Duration(token.TokenTimeout) * time.Second,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Load retrieves the bearer token and issued-at timestamp from Redis.
// Returns empty values on cache miss or error (enabling graceful fallback).
func (s *Store) Load() (string, int64, error) {
	ctx := context.Background()
	var data tokenData
	if err := s.client.HGetAll(ctx, s.key).Scan(&data); err != nil {
		return "", 0, err
	}
	return data.Bearer, data.IssuedAt, nil
}

// Store persists the bearer token and issued-at timestamp to Redis
// with a TTL matching the token timeout.
func (s *Store) Store(bearer string, issuedAt int64) error {
	ctx := context.Background()
	data := tokenData{Bearer: bearer, IssuedAt: issuedAt}
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, s.key, &data)
	pipe.Expire(ctx, s.key, s.ttl)
	_, err := pipe.Exec(ctx)
	return err
}
