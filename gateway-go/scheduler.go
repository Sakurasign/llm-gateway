package main

import "sync"

const defaultChannelMaxInFlight = 16

type channelLeases struct {
	mu          sync.Mutex
	maxInFlight int
	inFlight    map[leaseKey]int
}

func (s *channelLeases) currentInFlight(id int64) int {
	if s == nil || id == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight == nil {
		return 0
	}
	return s.inFlight[leaseKey{id: id}]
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
	chosenSet := false
	chosenLoadRate := 101
	chosenIdle := false
	chosenPreferred := false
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
		chLimit := limit
		if ch.maxInFlight > 0 {
			chLimit = ch.maxInFlight
		}
		if n >= chLimit {
			continue
		}
		isIdle := n == 0
		isPreferred := preferredID > 0 && ch.ID == preferredID
		loadRate := (n * 100) / chLimit

		// Sub2API-aligned scheduling order:
		// 1. Priority ASC (lower number = higher priority; equal default 50 for normal pool accounts)
		// 2. Idle-first spreading (idle accounts before busy accounts)
		// 3. Sticky Session preferred account within the same idle/busy tier
		// 4. LoadRate ASC (inFlight*100/concurrency)
		// 5. LRU LastUsedUnix ASC (never-used 0 first, then oldest last_used_at first)
		if !chosenSet {
			chosen = ch
			chosenSet = true
			chosenLoadRate = loadRate
			chosenIdle = isIdle
			chosenPreferred = isPreferred
			continue
		}
		better := false
		switch {
		case ch.priority != chosen.priority:
			better = ch.priority < chosen.priority
		case isIdle != chosenIdle:
			better = isIdle
		case isPreferred != chosenPreferred:
			better = isPreferred
		case loadRate != chosenLoadRate:
			better = loadRate < chosenLoadRate
		case ch.lastUsedUnix != chosen.lastUsedUnix:
			better = ch.lastUsedUnix < chosen.lastUsedUnix
		}
		if better {
			chosen = ch
			chosenLoadRate = loadRate
			chosenIdle = isIdle
			chosenPreferred = isPreferred
		}
	}
	if !chosenSet {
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
