package memory

import "sync"

// Store is an in-memory TokenStore. It keeps the bearer token and
// issued-at timestamp in local memory, protected by a mutex.
type Store struct {
	mu       sync.RWMutex
	bearer   string
	issuedAt int64
}

// Load returns the currently stored bearer token and issued-at timestamp.
func (s *Store) Load() (string, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bearer, s.issuedAt, nil
}

// Store persists the bearer token and issued-at timestamp in memory.
func (s *Store) Store(bearer string, issuedAt int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bearer = bearer
	s.issuedAt = issuedAt
	return nil
}
