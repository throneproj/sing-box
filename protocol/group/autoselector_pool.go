package group

import (
	"slices"
	"time"

	"github.com/sagernet/sing/common"
)

// A pooled group holds more members than it keeps up with. It probes, ranks and dials those of the current pool only,
// and once none of them answers, the ones after them take their place, going round after the last.

// poolReportWindow keeps what was measured in a pool the search has left in the status for a while.
const poolReportWindow = 3 * time.Minute

// poolTags is every member of a group that is not pooled. Caller holds s.access.
func (s *AutoSelector) poolTags() []string {
	if s.pool == nil {
		return s.tags
	}
	return s.pool
}

// poolAt is the pool that begins at start. A pinned member is part of every pool, ahead of the rest so that it is probed
// first. Caller holds s.access.
func (s *AutoSelector) poolAt(start int) []string {
	pool := s.tags[start:min(start+s.poolSize, len(s.tags))]
	if s.pinnedTag == "" || common.Contains(pool, s.pinnedTag) {
		return pool
	}
	return append([]string{s.pinnedTag}, pool...)
}

func (s *AutoSelector) setPoolLocked(start int) {
	s.poolStart = start
	s.pool = s.poolAt(start)
	s.benchOrder = s.pool
	s.benchIdx = 0
}

// search follows a round, begun at startedAt, in which no member answered. It goes through the rest of the pool and then
// the pools after it until a member answers. When all of them fail, the next search waits for an interval to pass.
func (s *AutoSelector) search(startedAt time.Time) {
	s.access.Lock()
	if s.poolSize == 0 || s.suspended || !s.lastSearchAt.IsZero() && time.Since(s.lastSearchAt) < s.interval {
		s.access.Unlock()
		return
	}
	s.searching = true
	origin := s.poolStart
	var first []string
	tried := make(map[string]bool)
	for _, tag := range s.poolTags() {
		if !s.members[tag].lastProbe.Before(startedAt) {
			first = append(first, tag)
			tried[tag] = true
		}
	}
	s.access.Unlock()
	defer func() {
		s.access.Lock()
		s.searching = false
		s.access.Unlock()
	}()

	for {
		batch := s.searchBatch(tried)
		if len(batch) == 0 {
			s.logger.Warn("auto-selector: none of ", len(s.tags), " members answered")
			s.access.Lock()
			s.lastSearchAt = time.Now()
			if s.poolStart != origin {
				s.setPoolLocked(origin)
				s.evaluateLocked(time.Now())
			}
			s.access.Unlock()
			return
		}
		batchAt := time.Now()
		results := s.probeBatch(batch, true)
		if s.ctx.Err() != nil {
			return
		}
		s.commitRound(results, batchAt)
		if s.answered(results) {
			break
		}
		if s.isSuspended() || s.pause.IsPaused() || s.isIdle() {
			return
		}
	}

	// The link may have been down rather than the members: then the first ones to fail answer by now too.
	againAt := time.Now()
	if again := s.probeBatch(first, true); s.answered(again) {
		s.access.Lock()
		s.rollbackLocked(startedAt)
		if s.poolStart != origin {
			s.setPoolLocked(origin)
		}
		s.access.Unlock()
		s.commitRound(again, againAt)
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// searchBatch takes the next members that are not in tried and adds them to it, moving on to the pool they are in. It is
// empty once every member has been tried.
func (s *AutoSelector) searchBatch(tried map[string]bool) []string {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()
	start := s.poolStart
	for seen := 0; seen < len(s.tags); seen += s.poolSize {
		var batch []string
		for _, tag := range s.poolAt(start) {
			if tried[tag] || s.members[tag].stall.heldOut(now) {
				continue
			}
			tried[tag] = true
			batch = append(batch, tag)
			if len(batch) == s.concurrency {
				break
			}
		}
		if len(batch) > 0 {
			if start != s.poolStart {
				s.setPoolLocked(start)
				s.evaluateLocked(now)
			}
			return batch
		}
		start += s.poolSize
		if start >= len(s.tags) {
			start = 0
		}
	}
	return nil
}

// answered reports whether any of the results is of a member that traffic can use: one that is held out answers probes
// as well.
func (s *AutoSelector) answered(results []probeResult) bool {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()
	return common.Any(results, func(result probeResult) bool {
		health := s.members[result.tag]
		return result.value != rttFailed && !health.stall.heldOut(now) && !(s.passive && health.passive.suspect(now))
	})
}

// reportedLocked is the ranking, followed by the members of other pools that were probed a short while ago.
func (s *AutoSelector) reportedLocked(now time.Time) []*rankedNode {
	if s.poolSize == 0 {
		return s.ranked
	}
	nodes := slices.Clone(s.ranked)
	current := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		current[node.tag] = true
	}
	for _, tag := range s.tags {
		health := s.members[tag]
		if current[tag] || health.probes == 0 || now.Sub(health.lastProbe) > poolReportWindow {
			continue
		}
		stats := health.stats(now)
		nodes = append(nodes, &rankedNode{tag: tag, tier: health.tier(stats, now), stats: stats})
	}
	return nodes
}

// touch marks the group as used. One that had gone idle checks its members again at once.
func (s *AutoSelector) touch() {
	if s.idleTimeout == 0 {
		return
	}
	idle := s.isIdle()
	s.lastActive.Store(time.Now())
	if !idle {
		return
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *AutoSelector) isIdle() bool {
	return s.idleTimeout > 0 && time.Since(s.lastActive.Load()) > s.idleTimeout
}
