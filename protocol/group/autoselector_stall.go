package group

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	stallLoadSize = 32 * 1024
	// Without data for stallPatience the second address is loaded as well, and without any for stallSilence after that
	// the member stalls. Both count ticks, so a device that sleeps meanwhile adds nothing to them.
	stallPatience = 1500 * time.Millisecond
	stallSilence  = 3 * time.Second
	stallTick     = 100 * time.Millisecond
	stallTimeout  = 15 * time.Second

	// The shortest time between two checks of a member in use.
	stallRecheckInterval = 5 * time.Minute
)

var stallLinks = [2]string{
	"http://speed.cloudflare.com/__down?bytes=" + strconv.Itoa(stallLoadSize),
	"http://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
}

// stallBackoff is how long a stalled member is held out of the selection. Each repeat takes the next step.
var stallBackoff = []time.Duration{
	5 * time.Minute,
	30 * time.Minute,
	3 * time.Hour,
}

// stallHealth is what loading data from a member showed on the current network. Guarded by AutoSelector.access.
type stallHealth struct {
	checkedAt time.Time
	heldUntil time.Time
	step      int
}

func (h *stallHealth) note(stalled bool, now time.Time) {
	if !stalled {
		*h = stallHealth{checkedAt: now}
		return
	}
	h.checkedAt = now
	h.heldUntil = now.Add(stallBackoff[min(h.step, len(stallBackoff)-1)])
	h.step++
}

func (h *stallHealth) passed() bool {
	return !h.checkedAt.IsZero() && h.step == 0
}

func (h *stallHealth) heldOut(now time.Time) bool {
	return now.Before(h.heldUntil)
}

// due reports whether the member is to be checked. While the screen is off, no verdict is renewed.
func (h *stallHealth) due(now time.Time, inUse bool) bool {
	switch {
	case h.checkedAt.IsZero():
		return true
	case isScreenOff() || h.heldOut(now):
		return false
	case h.passed():
		return inUse && now.Sub(h.checkedAt) >= stallRecheckInterval
	default:
		return true
	}
}

// rollbackSince forgets a stall that a local outage may have caused.
func (h *stallHealth) rollbackSince(since time.Time) {
	if h.step > 0 && !h.checkedAt.Before(since) {
		*h = stallHealth{}
	}
}

// checkStallsLocked starts the next check that is due. One at a time, since checks that crowd the link would take
// their own silence for a stall; each ends with an evaluation, which starts the one after it.
func (s *AutoSelector) checkStallsLocked(byTag map[string]*rankedNode, now time.Time) {
	if !s.stallCheck || s.stallChecking || !s.started || s.suspended || s.pause.IsPaused() {
		return
	}
	detour, loaded := s.outbounds[s.nextStallCheckLocked(byTag, now)]
	if !loaded {
		return
	}
	s.stallChecking = true
	go s.checkStall(detour)
}

// nextStallCheckLocked picks a member in use first, then one ready to take over. The latter can wait for the screen to
// come on as long as those in use are fine.
func (s *AutoSelector) nextStallCheckLocked(byTag map[string]*rankedNode, now time.Time) string {
	inUse := []string{s.pinnedTag}
	for _, detour := range []adapter.Outbound{s.selectedTCP.Load(), s.selectedUDP.Load()} {
		if detour != nil {
			inUse = append(inUse, detour.Tag())
		}
	}
	if s.balance && s.pinnedTag == "" {
		inUse = append(inUse, s.qualified...)
	}
	fine := true
	for _, tag := range inUse {
		node, loaded := byTag[tag]
		if !loaded || node.tier != tierHealthy && node.tier != tierStalled {
			continue
		}
		stall := &s.members[tag].stall
		if stall.due(now, true) {
			return tag
		}
		fine = fine && stall.passed() && s.qualifies(node)
	}
	if fine && isScreenOff() {
		return ""
	}
	for _, tag := range s.qualified {
		if s.members[tag].stall.due(now, false) {
			return tag
		}
	}
	return ""
}

func (s *AutoSelector) checkStall(detour adapter.Outbound) {
	startedAt := time.Now()
	stalled := s.stallTest(detour)
	now := time.Now()
	s.access.Lock()
	s.stallChecking = false
	if s.suspended || s.pause.IsPaused() || s.ctx.Err() != nil {
		s.access.Unlock()
		return
	}
	health := s.members[detour.Tag()]
	if !startedAt.Before(health.networkAt) {
		health.stall.note(stalled, now)
		if stalled {
			s.logger.Info("auto-selector: ", detour.Tag(), " freezes under load, held out for ", health.stall.heldUntil.Sub(now))
		}
	}
	s.evaluateLocked(now)
	exhausted := len(s.qualified) == 0
	s.access.Unlock()
	if s.balance {
		s.notifyReferences()
	}
	if stalled && exhausted {
		s.requestRound()
	}
}

// stallTest reports whether connections through detour go silent under load. An address that delivers, refuses or
// fails is enough not to say so.
func (s *AutoSelector) stallTest(detour adapter.Outbound) bool {
	ctx, cancel := context.WithTimeout(s.ctx, stallTimeout)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			// The transport's own context would let a hanging dial outlive the check.
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				return detour.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(address))
			},
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	received := make(chan struct{}, 1)
	ended := make(chan struct{}, len(stallLinks))
	load := func(link string) {
		stallLoad(ctx, client, link, received)
		ended <- struct{}{}
	}
	go load(stallLinks[0])
	ticker := time.NewTicker(stallTick)
	defer ticker.Stop()
	var (
		silence  time.Duration
		answered bool
		second   bool
		reached  chan bool
	)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ended:
			return false
		case <-received:
			answered = true
			silence = 0
		case isReached := <-reached:
			if !answered {
				return isReached
			}
		case <-ticker.C:
			silence += stallTick
		}
		if !second {
			if silence >= stallPatience {
				second = true
				silence = 0
				go load(stallLinks[1])
			}
			continue
		}
		if silence < stallSilence {
			continue
		}
		if answered {
			return true
		}
		if reached == nil {
			// Not a byte: the member either loses every large packet or cannot reach the addresses.
			reached = make(chan bool, 1)
			go func() {
				headCtx, headCancel := context.WithTimeout(ctx, s.probeTimeout)
				defer headCancel()
				response, err := stallRequest(headCtx, client, http.MethodHead, stallLinks[1])
				if err == nil {
					response.Body.Close()
				}
				reached <- err == nil
			}()
		}
	}
}

func stallLoad(ctx context.Context, client *http.Client, link string, received chan<- struct{}) {
	response, err := stallRequest(ctx, client, http.MethodGet, link)
	if err != nil {
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return
	}
	body := io.LimitReader(response.Body, stallLoadSize)
	buffer := make([]byte, 4096)
	for {
		n, err := body.Read(buffer)
		if n > 0 {
			select {
			case received <- struct{}{}:
			default:
			}
		}
		if err != nil {
			return
		}
	}
}

func stallRequest(ctx context.Context, client *http.Client, method string, link string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, link, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Range", "bytes=0-"+strconv.Itoa(stallLoadSize-1))
	return client.Do(request)
}
