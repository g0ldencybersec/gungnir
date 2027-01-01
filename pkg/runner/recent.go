package runner

import (
	"sync"
	"time"
)

// recentSet remembers names seen recently so the same name is not emitted
// over and over: a certificate's precert and final cert are both logged, and
// each lands in several logs. It keeps two generations and rotates them when
// the current one is full or too old, so a name is suppressed for between
// one and two rotation periods and memory stays bounded.
type recentSet struct {
	mu        sync.Mutex
	cur, prev map[string]struct{}
	max       int
	maxAge    time.Duration
	rotated   time.Time
}

func newRecentSet(max int, maxAge time.Duration) *recentSet {
	return &recentSet{
		cur:     make(map[string]struct{}),
		max:     max,
		maxAge:  maxAge,
		rotated: time.Now(),
	}
}

// seen reports whether name was seen recently, and records it if not.
func (s *recentSet) seen(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.cur) >= s.max || time.Since(s.rotated) >= s.maxAge {
		s.prev = s.cur
		s.cur = make(map[string]struct{})
		s.rotated = time.Now()
	}

	if _, ok := s.cur[name]; ok {
		return true
	}
	if _, ok := s.prev[name]; ok {
		return true
	}
	s.cur[name] = struct{}{}
	return false
}
