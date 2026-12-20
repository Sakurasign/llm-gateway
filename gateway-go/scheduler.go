package main

import "sync"

const defaultChannelMaxInFlight = 16

type channelLeases struct {
	mu          sync.Mutex
	maxInFlight int
	inFlight    map[leaseKey]int
}

// Imported routes can have different model IDs while sharing the same upstream credential.
type leaseKey struct {
	id     int64
	legacy bool
}

func (ch Channel) leaseKey() leaseKey {
	if ch.legacyChannelID != 0 {
		return leaseKey{id: ch.legacyChannelID, legacy: true}
	}
	return leaseKey{id: ch.ID}
}

func (s *channelLeases) acquire(ordered []Channel) (Channel, func(), bool) {
	return s.acquirePreferred(ordered, 0)
}

func (s *channelLeases) acquirePreferred(ordered []Channel, preferredID int64) (Channel, func(), bool) {
	if s == nil || len(ordered) == 0 {
		return Channel{}, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	limit := s.maxInFlight
	if limit <= 0 {
		limit = defaultChannelMaxInFlight
	}
	if s.inFlight == nil {
		s.inFlight = make(map[leaseKey]int)
	}

	seen := make(map[leaseKey]struct{}, len(ordered))
	var chosen Channel
	chosenCount := -1
	for _, ch := range ordered {
		if !ch.Enabled {
			continue
		}
		key := ch.leaseKey()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		n := s.inFlight[key]
		if n >= limit {
			continue
		}
		if chosenCount < 0 || (n == 0 && chosenCount > 0) || ((n == 0) == (chosenCount == 0) && ch.ID == preferredID) {
			chosen, chosenCount = ch, n
		}
		if n == 0 && (preferredID == 0 || ch.ID == preferredID) {
			break
		}
	}
	if chosenCount < 0 {
		return Channel{}, nil, false
	}

	id := chosen.leaseKey()
	s.inFlight[id]++
	var once sync.Once
	return chosen, func() {
		once.Do(func() {
			s.mu.Lock()
			if n := s.inFlight[id]; n <= 1 {
				delete(s.inFlight, id)
			} else {
				s.inFlight[id] = n - 1
			}
			s.mu.Unlock()
		})
	}, true
}
