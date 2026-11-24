package group

import (
	"context"
	"crypto/tls"
	"io"
	"math/rand"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterAutoSelector(registry *outbound.Registry) {
	outbound.Register[option.AutoSelectorOutboundOptions](registry, C.TypeAutoSelector, NewAutoSelector)
}

var (
	_ adapter.OutboundGroup           = (*AutoSelector)(nil)
	_ adapter.URLTestGroup            = (*AutoSelector)(nil)
	_ adapter.Referrer                = (*AutoSelector)(nil)
	_ adapter.InterfaceUpdateListener = (*AutoSelector)(nil)
	_ adapter.DialFailureListener     = (*AutoSelector)(nil)
)

const (
	BalanceModeRotate     = "rotate"
	BalanceModeConnection = "connection"
)

const (
	StrategyLatency  = "latency"
	StrategyPriority = "priority"
)

const (
	defaultAutoInterval      = 1 * time.Minute
	defaultAutoBenchInterval = 10 * time.Minute
	defaultAutoSampling      = 10
	defaultAutoActiveSize    = 10
	defaultAutoTimeout       = 5 * time.Second
	defaultAutoConcurrency   = 16
	defaultAutoTolerance     = 100
	defaultAutoFailTolerance = 0.5
	// The qualified set is the instant-failover pool, so it defaults to more
	// than one: with a set of one, a single working member is enough to stop
	// caring whether any other still works, and its failure means a cold search.
	defaultAutoExpected        = 5
	defaultAutoBalanceInterval = 30 * time.Second
	defaultAutoDialRetries     = 2
	defaultAutoFailbackChecks  = 3
	defaultAutoFailbackDelay   = 1 * time.Minute

	// How often the selected member alone is re-probed. Independent of the tier
	// interval on purpose: a broken exit that still accepts TCP produces no dial
	// error at all, so nothing else would notice it until the next full round.
	defaultAutoWatchInterval = 15 * time.Second
	// Floor between two pulled-forward rounds. A member usually fails several
	// dials in a row and each must not buy its own sweep.
	minKickGap = 5 * time.Second

	// A round of this many probes that all fail is suspicious enough to spend a
	// connectivity check on; below it, the sampling ring absorbs the noise.
	outageProbeQuorum = 4
	// Failure samples and dial cooldowns recorded this long before an outage was
	// confirmed are rolled back — they were the local network, not the servers.
	outageRollbackWindow = 45 * time.Second
	// How often to re-test the local network while suspended.
	recoveryInterval = 5 * time.Second
	// A blocked connectivity URL must delay recovery, not prevent it.
	osResumeGrace = 5 * time.Minute
	// Probes run while neither signal says the link is back; tiny, since most will fail.
	optimisticProbeInterval = 30 * time.Second
	optimisticProbeSize     = 3
	// Distinct members failing back to back in the dial path before we spend an
	// out-of-band connectivity check.
	dialOutageSuspicion = 3
	// How long a connectivity verdict may be reused.
	connectivityTTL = 5 * time.Second
)

// dialBackoff is the cooldown ladder applied to a member after consecutive
// failed dials. The first step is deliberately short: one failure should move
// traffic off a member immediately, but must not exile it for minutes.
var dialBackoff = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	45 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
}

// AutoSelectorMemberStatus is one member's externally visible health. Everything
// the UI needs to explain a decision is here — nothing about the selector's
// state should require guessing from logs.
type AutoSelectorMemberStatus struct {
	Tag           string    `json:"tag"`
	Rank          int       `json:"rank"`
	State         string    `json:"state"`
	Selected      bool      `json:"selected"`
	SelectedUDP   bool      `json:"selected_udp"`
	Qualified     bool      `json:"qualified"`
	Active        bool      `json:"active"`
	AverageMs     int       `json:"average_ms"`
	DeviationMs   int       `json:"deviation_ms"`
	MinMs         int       `json:"min_ms"`
	MaxMs         int       `json:"max_ms"`
	Samples       int       `json:"samples"`
	Failures      int       `json:"failures"`
	Probes        int       `json:"probes"`
	DialTotal     int       `json:"dial_total"`
	DialFail      int       `json:"dial_fail"`
	LastOK        time.Time `json:"last_ok"`
	LastProbe     time.Time `json:"last_probe"`
	CooldownUntil time.Time `json:"cooldown_until"`
	LastError     string    `json:"last_error"`
	Priority      int       `json:"priority"`
	Streak        int       `json:"streak"`
	LastFailure   time.Time `json:"last_failure"`
	// Passive scoring. Recent* are the decaying counts the suspect rule reads.
	FirstByteMs     int       `json:"first_byte_ms"`
	PassiveAnswered int       `json:"passive_answered"`
	PassiveFailed   int       `json:"passive_failed"`
	RecentAnswered  int       `json:"recent_answered"`
	RecentFailed    int       `json:"recent_failed"`
	SuspectUntil    time.Time `json:"suspect_until"`
}

// AutoSelectorStatus is a point-in-time snapshot of a whole group.
type AutoSelectorStatus struct {
	Tag         string `json:"tag"`
	Phase       string `json:"phase"`
	Selected    string `json:"selected"`
	SelectedUDP string `json:"selected_udp"`
	// Pinned is the member a user chose by hand, empty when fully automatic. It
	// is reported separately from Selected because the two differ whenever the
	// pinned member is not currently healthy.
	Pinned           string                     `json:"pinned"`
	Strategy         string                     `json:"strategy"`
	FailbackChecks   int                        `json:"failback_checks"`
	FailbackDelay    time.Duration              `json:"failback_delay"`
	Passive          bool                       `json:"passive"`
	SitesRemembered  int                        `json:"sites_remembered"`
	Balance          bool                       `json:"balance"`
	BalanceMode      string                     `json:"balance_mode"`
	Suspended        bool                       `json:"suspended"`
	SuspendedSince   time.Time                  `json:"suspended_since"`
	MembersTotal     int                        `json:"members_total"`
	MembersProbed    int                        `json:"members_probed"`
	MembersAlive     int                        `json:"members_alive"`
	MembersQualified int                        `json:"members_qualified"`
	MembersCooldown  int                        `json:"members_cooldown"`
	ProbesInFlight   int                        `json:"probes_in_flight"`
	RoundsCompleted  int                        `json:"rounds_completed"`
	LastRoundAt      time.Time                  `json:"last_round_at"`
	NextRoundAt      time.Time                  `json:"next_round_at"`
	LastSwitchAt     time.Time                  `json:"last_switch_at"`
	LastSwitchReason string                     `json:"last_switch_reason"`
	Members          []AutoSelectorMemberStatus `json:"members"`
}

// AutoSelectorGroup is the contract callers outside this package (the RPC
// layer) assert against: full introspection, plus the two actions a UI needs.
type AutoSelectorGroup interface {
	adapter.OutboundGroup
	Status() AutoSelectorStatus
	CheckOutbounds()
	SelectOutbound(tag string) bool
}

type AutoSelector struct {
	outbound.Adapter
	ctx      context.Context
	cancel   context.CancelFunc
	outbound adapter.OutboundManager
	network  adapter.NetworkManager
	pause    pause.Manager
	history  *urltest.HistoryStorage
	logger   logger.ContextLogger

	tags        []string
	upstreamTag string
	upstream    adapter.Outbound
	link        string
	connectURL  string

	interval        time.Duration
	benchInterval   time.Duration
	watchInterval   time.Duration
	activeSize      int
	sampling        int
	probeTimeout    time.Duration
	concurrency     int
	tolerance       time.Duration
	maxRTT          time.Duration
	failTolerance   float64
	baselines       []time.Duration
	expected        int
	balance         bool
	balanceMode     string
	balanceInterval time.Duration
	dialRetries     int
	poolSize        int
	idleTimeout     time.Duration

	strategy       string
	tiers          [][]string
	priority       map[string]int
	warm           []option.AutoSelectorWarmEntry
	failbackChecks int
	failbackDelay  time.Duration

	passive       bool
	siteMemory    time.Duration
	replyTimeout  time.Duration
	sites         map[string]*siteRecord
	sitesPrunedAt time.Time

	stallCheck    bool
	stallChecking bool

	interruptGroup               *interrupt.Group
	attachedGroup                *interrupt.Group
	interruptExternalConnections bool
	// Set while the selector tears down its own connections, which say nothing about their members.
	interrupting atomic.Bool

	access     sync.Mutex
	members    map[string]*memberHealth
	outbounds  map[string]adapter.Outbound
	handles    map[string]adapter.Outbound
	ranked     []*rankedNode
	qualified  []string
	activeSet  map[string]bool
	benchOrder []string
	benchIdx   int

	// Nil unless the group is pooled.
	pool         []string
	poolStart    int
	searching    bool
	lastSearchAt time.Time
	lastActive   common.TypedValue[time.Time]

	selectedTCP common.TypedValue[adapter.Outbound]
	selectedUDP common.TypedValue[adapter.Outbound]

	pinnedTag        string
	suspended        bool
	suspendedSince   time.Time
	optimisticIdx    int
	roundsCompleted  int
	lastRoundAt      time.Time
	nextRoundAt      time.Time
	probesInFlight   int
	lastSwitchAt     time.Time
	lastSwitchReason string
	started          bool
	nextRotateAt     time.Time
	lastKickAt       time.Time
	recentDialFails  map[string]time.Time

	networkIndex       int
	networkEnvironment uint64
	sweepPending       bool
	lastSweepAt        time.Time

	connAccess    sync.Mutex
	connOK        bool
	connCheckedAt time.Time

	upstreamAccess    sync.Mutex
	upstreamAlive     bool
	upstreamCheckedAt time.Time

	pauseCallback *list.Element[pause.Callback]
	kick          chan struct{}
	close         chan struct{}
	closeOnce     sync.Once
}

func NewAutoSelector(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.AutoSelectorOutboundOptions) (adapter.Outbound, error) {
	switch options.Strategy {
	case "", StrategyLatency, StrategyPriority:
	default:
		return nil, E.New("unknown strategy: ", options.Strategy)
	}
	tags, err := bindMembers(ctx, options.Outbounds)
	if err != nil {
		return nil, err
	}
	groupCtx, cancel := context.WithCancel(ctx)
	s := &AutoSelector{
		Adapter:                      outbound.NewAdapter(C.TypeAutoSelector, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:                          groupCtx,
		cancel:                       cancel,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		network:                      service.FromContext[adapter.NetworkManager](ctx),
		pause:                        service.FromContext[pause.Manager](ctx),
		history:                      service.PtrFromContext[urltest.HistoryStorage](ctx),
		logger:                       logger,
		tags:                         tags,
		link:                         options.URL,
		connectURL:                   options.ConnectivityURL,
		interval:                     time.Duration(options.Interval),
		benchInterval:                time.Duration(options.BenchInterval),
		watchInterval:                time.Duration(options.WatchInterval),
		activeSize:                   options.ActiveSize,
		sampling:                     options.Sampling,
		probeTimeout:                 time.Duration(options.Timeout),
		concurrency:                  options.Concurrency,
		maxRTT:                       time.Duration(options.MaxRTT),
		failTolerance:                options.FailTolerance,
		expected:                     options.Expected,
		balance:                      options.Balance,
		balanceMode:                  options.BalanceMode,
		balanceInterval:              time.Duration(options.BalanceInterval),
		dialRetries:                  options.DialRetries,
		poolSize:                     options.PoolSize,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		strategy:                     options.Strategy,
		tiers:                        make([][]string, len(options.Tiers)),
		warm:                         options.Warm,
		failbackChecks:               options.FailbackChecks,
		failbackDelay:                time.Duration(options.FailbackDelay),
		stallCheck:                   options.StallCheck,
		interruptGroup:               interrupt.NewGroup(),
		attachedGroup:                interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
		members:                      make(map[string]*memberHealth, len(tags)),
		outbounds:                    make(map[string]adapter.Outbound, len(tags)),
		handles:                      make(map[string]adapter.Outbound, len(tags)),
		activeSet:                    make(map[string]bool),
		recentDialFails:              make(map[string]time.Time),
		kick:                         make(chan struct{}, 1),
		close:                        make(chan struct{}),
	}
	err = adapter.BindOutboundReference(ctx, options.Upstream, &s.upstreamTag)
	if err != nil {
		return nil, E.Cause(err, "upstream")
	}
	err = adapter.BindOutboundReference(ctx, options.Pinned, &s.pinnedTag)
	if err != nil {
		return nil, E.Cause(err, "pinned")
	}
	for i, tier := range options.Tiers {
		s.tiers[i] = make([]string, len(tier))
		for j, reference := range tier {
			err = adapter.BindOutboundReference(ctx, reference, &s.tiers[i][j])
			if err != nil {
				return nil, E.Cause(err, "tiers[", i, "][", j, "]")
			}
		}
	}
	if options.Passive != nil && options.Passive.Enabled {
		s.passive = true
		s.siteMemory = time.Duration(options.Passive.SiteMemory)
		s.sites = make(map[string]*siteRecord)
	}
	if options.Tolerance > 0 {
		s.tolerance = time.Duration(options.Tolerance) * time.Millisecond
	} else {
		s.tolerance = defaultAutoTolerance * time.Millisecond
	}
	for _, baseline := range options.Baselines {
		s.baselines = append(s.baselines, time.Duration(baseline))
	}
	s.applyDefaults()
	return s, nil
}

// initializeMembers fills what is keyed by member tag, once every reference is resolved to one.
func (s *AutoSelector) initializeMembers() error {
	if s.strategy == StrategyPriority {
		priority, err := memberPriority(s.tags, s.tiers)
		if err != nil {
			return err
		}
		s.priority = priority
	}
	// Just past the passiveProbeStretch an active member may go unprobed, so a left network's results expire quickly.
	validity := s.interval * (passiveProbeStretch + 1)
	if benchValidity := s.benchInterval * 2; benchValidity > validity {
		// Bench members are probed far less often than active ones; without this
		// their samples would expire before the next probe and they would sink
		// back to "untested" forever.
		validity = benchValidity
	}
	for _, memberTag := range s.tags {
		s.members[memberTag] = newMemberHealth(memberTag, s.sampling, validity)
	}
	now := time.Now()
	s.lastActive.Store(now)
	s.restoreWarm(s.warm, now)
	// Replayed samples feed the average and the first pick, but never count as a best time.
	for _, health := range s.members {
		health.networkAt = now
	}
	// Silently dropped when it names a member this build no longer contains —
	// the pool is rebuilt from a ranked list and the pinned server may simply
	// not have made the cut this time.
	if !common.Contains(s.tags, s.pinnedTag) {
		s.pinnedTag = ""
	}
	s.benchOrder = append(s.benchOrder, s.tags...)
	if s.poolSize > 0 {
		s.setPoolLocked(0)
	}
	return nil
}

// restoreWarm replays the caller's saved health as a single aged sample per
// member, which is all it takes to start with a real ranking instead of a pool
// of unknowns. Replaying with the original age rather than as fresh data is the
// safeguard: an entry older than the sampling window is already invisible to
// stats(), so a selector that has been stopped for a long time still starts
// cold, and one real probe always outweighs what was restored.
func (s *AutoSelector) restoreWarm(entries []option.AutoSelectorWarmEntry, now time.Time) int {
	restored := 0
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		health, loaded := s.members[entry.Tag]
		if !loaded || seen[entry.Tag] {
			continue
		}
		seen[entry.Tag] = true
		value := rttFailed
		if entry.RTT > 0 {
			value = time.Duration(entry.RTT) * time.Millisecond
		}
		at := now.Add(-time.Duration(entry.Age) * time.Second)
		if now.Sub(at) > health.validity {
			continue
		}
		health.put(value, at)
		restored++
	}
	return restored
}

func (s *AutoSelector) applyDefaults() {
	if s.interval <= 0 {
		s.interval = defaultAutoInterval
	}
	if s.benchInterval <= 0 {
		s.benchInterval = defaultAutoBenchInterval
	}
	if s.benchInterval < s.interval {
		s.benchInterval = s.interval
	}
	if s.sampling <= 0 {
		s.sampling = defaultAutoSampling
	}
	if s.activeSize <= 0 {
		s.activeSize = defaultAutoActiveSize
	}
	if s.expected <= 0 {
		s.expected = defaultAutoExpected
	}
	// The qualified set must sit inside the fast-probed set, or members would be
	// advertised as ready to take over on stale bench-rate measurements.
	if s.activeSize < s.expected {
		s.activeSize = s.expected
	}
	if s.activeSize > len(s.tags) {
		s.activeSize = len(s.tags)
	}
	if s.watchInterval <= 0 {
		s.watchInterval = defaultAutoWatchInterval
	}
	if s.watchInterval > s.interval {
		// Watching slower than the tier itself is probed would make it dead
		// weight; at that point the round already covers the selected member.
		s.watchInterval = s.interval
	}
	if s.probeTimeout <= 0 {
		s.probeTimeout = defaultAutoTimeout
	}
	if s.concurrency <= 0 {
		s.concurrency = defaultAutoConcurrency
	}
	if s.failTolerance <= 0 || s.failTolerance > 1 {
		s.failTolerance = defaultAutoFailTolerance
	}
	if s.balanceMode != BalanceModeConnection {
		s.balanceMode = BalanceModeRotate
	}
	if s.balanceInterval <= 0 {
		s.balanceInterval = defaultAutoBalanceInterval
	}
	if s.dialRetries < 0 {
		s.dialRetries = 0
	} else if s.dialRetries == 0 {
		s.dialRetries = defaultAutoDialRetries
	}
	if s.strategy == "" {
		s.strategy = StrategyLatency
	}
	if s.failbackChecks <= 0 {
		s.failbackChecks = defaultAutoFailbackChecks
	}
	// The ring cannot show more checks in a row than it holds.
	if s.failbackChecks > s.sampling {
		s.failbackChecks = s.sampling
	}
	if s.failbackDelay <= 0 {
		s.failbackDelay = defaultAutoFailbackDelay
	}
	if s.siteMemory <= 0 {
		s.siteMemory = defaultAutoSiteMemory
	}
	if s.replyTimeout <= 0 {
		s.replyTimeout = passiveReplyTimeout
	}
	s.poolSize = max(s.poolSize, 0)
}

// memberPriority maps each member to the index of the first tier listing it.
func memberPriority(tags []string, tiers [][]string) (map[string]int, error) {
	priority := make(map[string]int, len(tags))
	if len(tiers) == 0 {
		for i, tag := range tags {
			if _, loaded := priority[tag]; !loaded {
				priority[tag] = i
			}
		}
		return priority, nil
	}
	members := make(map[string]bool, len(tags))
	for _, tag := range tags {
		members[tag] = true
	}
	for i, tier := range tiers {
		for _, tag := range tier {
			if !members[tag] {
				return nil, E.New("tier ", i, ": unknown member ", tag)
			}
			if _, loaded := priority[tag]; !loaded {
				priority[tag] = i
			}
		}
	}
	for _, tag := range tags {
		if _, loaded := priority[tag]; !loaded {
			priority[tag] = len(tiers)
		}
	}
	return priority, nil
}

func (s *AutoSelector) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		return s.start()
	case adapter.StartStateStarted:
		index, environment := s.currentNetwork()
		s.access.Lock()
		s.started = true
		s.observeNetworkLocked(index, environment)
		s.access.Unlock()
		scope.Add(s.shutdown)
		go s.loop()
		go s.watchLoop()
	}
	return nil
}

func (s *AutoSelector) start() error {
	err := s.initializeMembers()
	if err != nil {
		return err
	}
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.outbounds[tag] = detour
		_, isGroup := detour.(adapter.OutboundGroup)
		_, isFlow := detour.(adapter.FlowOutbound)
		if !isGroup && !isFlow {
			s.handles[tag] = &memberHandle{Outbound: detour, selector: s}
		}
	}
	if s.upstreamTag != "" {
		upstream, loaded := s.outbound.Outbound(s.upstreamTag)
		if !loaded {
			return E.New("upstream not found: ", s.upstreamTag)
		}
		s.upstream = upstream
	}

	s.access.Lock()
	// The caller's ordering is the ranking prior: seed with it so a selection
	// exists before the first probe lands.
	pool := s.poolTags()
	s.ranked = make([]*rankedNode, 0, len(pool))
	for _, tag := range pool {
		s.ranked = append(s.ranked, &rankedNode{tag: tag, tier: tierUntested})
	}
	s.refreshActiveSetLocked()
	// Restored health only pays off if it is ranked before the first pick is
	// made — otherwise the selection below still falls back to the prior and the
	// warm data does nothing until the first round lands.
	warmed := 0
	for _, health := range s.members {
		if health.probes > 0 {
			warmed++
		}
	}
	if warmed > 0 {
		s.evaluateLocked(time.Now())
	}
	s.access.Unlock()
	if warmed > 0 {
		s.logger.Info("auto-selector: restored health for ", warmed, " of ", len(s.tags), " members")
	}

	// A warm start has already ranked and chosen on real measurements, which
	// beats both the cached tag and the ordering prior. Only fall back when
	// nothing has been picked.
	if s.selectedFor(N.NetworkTCP) != nil {
		return nil
	}

	var restored adapter.Outbound
	if s.Tag() != "" {
		if cacheFile := service.FromContext[adapter.CacheFile](s.ctx); cacheFile != nil {
			if selected := cacheFile.LoadSelected(s.Tag()); common.Contains(pool, selected) {
				restored = s.outbounds[selected]
			}
		}
	}
	if restored == nil {
		restored = s.outbounds[s.tags[0]]
	}
	s.setSelected(restored, N.NetworkTCP, "initial")
	if common.Contains(restored.Network(), N.NetworkUDP) {
		s.setSelected(restored, N.NetworkUDP, "initial")
	} else {
		for _, tag := range pool {
			if detour := s.outbounds[tag]; common.Contains(detour.Network(), N.NetworkUDP) {
				s.setSelected(detour, N.NetworkUDP, "initial")
				break
			}
		}
	}
	return nil
}

func (s *AutoSelector) shutdown() error {
	s.closeOnce.Do(func() {
		close(s.close)
		s.cancel()
	})
	s.access.Lock()
	if s.pauseCallback != nil {
		s.pause.UnregisterCallback(s.pauseCallback)
		s.pauseCallback = nil
	}
	s.access.Unlock()
	return nil
}

func (s *AutoSelector) All() []string {
	return s.tags
}

func (s *AutoSelector) Dependencies() []string {
	if s.upstreamTag == "" {
		return s.tags
	}
	return append(slices.Clone(s.tags), s.upstreamTag)
}

// Selected is what the router resolves this group to for every connection. A plain member is returned as a
// memberHandle, so routed connections are still dialed by the group and keep inline failover, dial cooldowns and
// balancing. Nested groups and flow outbounds are returned as they are: the router has to keep resolving through
// the former, and the TUN stack keys its flow state on the exact latter.
func (s *AutoSelector) Selected(network string) adapter.Outbound {
	detour := s.selectedFor(network)
	if detour == nil {
		return nil
	}
	if handle, loaded := s.handles[detour.Tag()]; loaded {
		return handle
	}
	return detour
}

// AttachConnection keeps routed connections apart from the ones the group dialed itself: the router attaches a
// connection before dialing it, so the interrupt that follows a successful failover must leave attached ones alone,
// or it would close the very connection that failover just rescued.
func (s *AutoSelector) AttachConnection(closer io.Closer) func() {
	s.touch()
	return s.attachedGroup.Add(closer, true)
}

func (s *AutoSelector) References() ([]string, []string) {
	s.access.Lock()
	defer s.access.Unlock()
	var references []string
	selectedTCP := s.selectedTCP.Load()
	if selectedTCP != nil {
		references = append(references, selectedTCP.Tag())
	}
	if selectedUDP := s.selectedUDP.Load(); selectedUDP != nil && selectedUDP != selectedTCP {
		references = append(references, selectedUDP.Tag())
	}
	// While balancing, the whole balance set carries traffic, not only the current pick.
	if s.balance && s.pinnedTag == "" {
		references = append(references, s.balanceSetLocked(N.NetworkTCP)...)
	}
	return references, nil
}

func (s *AutoSelector) notifyReferences() {
	if s.history != nil {
		s.history.NotifyUpdated()
	}
}

// SelectOutbound pins the group to one member, as the clash API's group
// selection does. The prober keeps running and will move off it if it dies.
// SelectOutbound pins the group to one member. An empty tag hands it back to
// automatic selection.
//
// The pin is a preference, not an override of the safety net: it is honoured for
// as long as that member stays healthy, and the moment it stops being healthy
// the ranking takes over exactly as it would otherwise. It resumes on its own
// once the member recovers. Anything stricter would turn an auto selector into a
// manual one — the point is to break a tie between members that measure alike,
// not to sit on a server that has stopped working.
func (s *AutoSelector) SelectOutbound(tag string) bool {
	if tag == "" {
		s.access.Lock()
		s.pinnedTag = ""
		s.evaluateLocked(time.Now())
		s.access.Unlock()
		s.logger.Info("auto-selector: released the pinned member, back to automatic")
		if s.balance {
			s.notifyReferences()
		}
		return true
	}
	detour, loaded := s.outbounds[tag]
	if !loaded {
		return false
	}
	s.access.Lock()
	s.pinnedTag = tag
	if s.poolSize > 0 {
		s.setPoolLocked(s.poolStart)
	}
	s.access.Unlock()

	s.setSelected(detour, N.NetworkTCP, "pinned by user")
	if common.Contains(detour.Network(), N.NetworkUDP) {
		s.setSelected(detour, N.NetworkUDP, "pinned by user")
	}
	if s.balance {
		s.notifyReferences()
	}
	return true
}

// pinnedFor returns the pinned member when it is currently fit to carry traffic
// on this network. Caller holds s.access.
func (s *AutoSelector) pinnedFor(network string, byTag map[string]*rankedNode) adapter.Outbound {
	if s.pinnedTag == "" {
		return nil
	}
	node, loaded := byTag[s.pinnedTag]
	if !loaded || node.tier != tierHealthy || node.suspect {
		return nil
	}
	if node.unproven && s.members[s.pinnedTag].stall.step > 0 {
		// It froze before, so it has to pass a check to come back.
		return nil
	}
	detour, loaded := s.outbounds[s.pinnedTag]
	if !loaded || !common.Contains(detour.Network(), network) {
		return nil
	}
	return detour
}

// ---------------------------------------------------------------- probing ---

func (s *AutoSelector) loop() {
	// Probe the active set straight away so the first pick is informed rather
	// than inherited from the ranking prior.
	lastRound := time.Now()
	if !s.runRound(true) {
		s.search(lastRound)
	}

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	s.access.Lock()
	s.pauseCallback = pause.RegisterTicker(s.pause, ticker, s.interval, nil)
	s.nextRoundAt = time.Now().Add(s.interval)
	s.access.Unlock()

	for {
		urgent := false
		select {
		case <-s.close:
			return
		case <-s.kick:
			urgent = true
		case <-ticker.C:
		}
		if s.isSuspended() || s.isIdle() {
			// The recovery goroutine owns probing while suspended.
			continue
		}
		now := time.Now()
		if !urgent && !sleepDue(lastRound, now, s.interval, s.interval*sleepRoundStretch) {
			s.access.Lock()
			s.nextRoundAt = now.Add(s.interval)
			s.access.Unlock()
			continue
		}
		lastRound = now
		answered := s.runRound(urgent)
		s.sweepStale()
		if !answered {
			s.search(now)
		}
		s.access.Lock()
		s.nextRoundAt = time.Now().Add(s.interval)
		s.access.Unlock()
	}
}

// requestRound pulls the next round forward instead of waiting out the tier
// interval. Debounced, because the events that call for it — a member failing
// its dials, the watchdog losing the exit — arrive in bursts, and each one must
// not buy its own sweep.
func (s *AutoSelector) requestRound() {
	s.access.Lock()
	if !s.lastKickAt.IsZero() && time.Since(s.lastKickAt) < minKickGap {
		s.access.Unlock()
		return
	}
	s.lastKickAt = time.Now()
	s.access.Unlock()
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// InterfaceUpdated pulls an urgent round forward when the default network changes or the platform resets it. A move
// to another network also retires what was measured on the old one and schedules a sweep of the members the urgent
// round does not reach; a reset on the same network does neither, since platforms reset on every wake. Not debounced
// like requestRound, since a kick that landed just before the change probed the old network. While suspended,
// recovery watches the network.
func (s *AutoSelector) InterfaceUpdated(_ context.Context) {
	now := time.Now()
	paused := s.pause.IsPaused()
	index, environment := s.currentNetwork()
	s.access.Lock()
	if s.started && s.observeNetworkLocked(index, environment) {
		for _, health := range s.members {
			health.networkAt = now
			health.stall = stallHealth{}
		}
		s.sweepPending = true
	}
	if paused || !s.started || s.suspended {
		s.access.Unlock()
		return
	}
	s.lastKickAt = now
	s.access.Unlock()
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// currentNetwork identifies the network behind the default route: the interface index tells another interface, the
// environment (gateways, SSID) another network on the same one. Zero means unknown.
func (s *AutoSelector) currentNetwork() (int, uint64) {
	if s.network == nil {
		return 0, 0
	}
	defaultInterface := s.network.DefaultNetworkInterface()
	if defaultInterface == nil {
		return 0, 0
	}
	return defaultInterface.Index, s.network.NetworkEnvironment()
}

// observeNetworkLocked records the current network and reports whether it differs from the last one seen. An unknown
// value is no evidence either way, so it neither counts as a change nor replaces what was known.
func (s *AutoSelector) observeNetworkLocked(index int, environment uint64) bool {
	changed := s.networkIndex != 0 && index != 0 && index != s.networkIndex ||
		s.networkEnvironment != 0 && environment != 0 && environment != s.networkEnvironment
	if index != 0 {
		s.networkIndex = index
	}
	if environment != 0 {
		s.networkEnvironment = environment
	}
	return changed
}

// watchLoop re-probes the selected member, and only that one, on its own short
// interval. The tier interval is tuned for the cost of sweeping hundreds of
// members, which makes it far too slow for the one member actually carrying
// traffic — and a broken exit does not always announce itself: a server that
// still completes a TCP handshake but tunnels nothing produces no dial error, so
// nothing in the dial path would ever notice.
func (s *AutoSelector) watchLoop() {
	ticker := time.NewTicker(s.watchInterval)
	defer ticker.Stop()
	pauseCallback := pause.RegisterTicker(s.pause, ticker, s.watchInterval, nil)
	defer s.pause.UnregisterCallback(pauseCallback)
	sleepInterval := max(sleepWatchInterval, s.watchInterval)
	var lastWatch time.Time
	for {
		select {
		case <-s.close:
			return
		case <-ticker.C:
		}
		if s.isSuspended() || s.isIdle() {
			continue
		}
		now := time.Now()
		if !sleepDue(lastWatch, now, s.watchInterval, sleepInterval) {
			continue
		}
		lastWatch = now
		// Real traffic answering since the last tick already says what the probe would.
		if detour := s.selectedFor(N.NetworkTCP); detour != nil && !s.serving(detour.Tag()) {
			s.watchSelected(detour)
		}
		s.access.Lock()
		recovering := s.recoveringLocked()
		s.access.Unlock()
		if recovering != nil {
			s.confirmRecovery(recovering)
		}
	}
}

func (s *AutoSelector) watchSelected(detour adapter.Outbound) {
	startedAt := time.Now()
	value, err := s.probe(detour)
	now := time.Now()
	if value != rttFailed {
		s.access.Lock()
		if health, loaded := s.members[detour.Tag()]; loaded && !startedAt.Before(health.networkAt) {
			// At most one sample per interval, or a member's own traffic would fill its ring with loaded samples. The
			// first one on a new network always counts.
			if now.Sub(health.lastProbe) >= s.interval || !health.lastProbe.After(health.networkAt) {
				health.put(value, now)
			} else {
				health.lastOK = now
			}
			health.lastDialErr = ""
			health.clearCooldown()
		}
		s.access.Unlock()
		return
	}
	if isLocalNetworkError(err) {
		go s.assessOutage()
		return
	}
	// One failed probe is a signal, not a verdict — it goes into the ring
	// like any other and the ranking decides what it is worth. What it does
	// buy is an immediate round over the active tier, so the answer comes in
	// seconds rather than at the next tick.
	s.access.Lock()
	health, loaded := s.members[detour.Tag()]
	if loaded && startedAt.Before(health.networkAt) {
		// The network changed under the probe, and the change has already pulled a round forward.
		s.access.Unlock()
		return
	}
	if loaded {
		health.put(rttFailed, now)
		if err != nil {
			health.lastDialErr = err.Error()
		}
	}
	s.evaluateLocked(now)
	s.access.Unlock()
	s.logger.Debug("auto-selector: selected member ", detour.Tag(), " failed its watch probe, checking the active tier")
	s.requestRound()
}

// recoveringLocked returns the higher-priority member the group would move back up to once it settles, while its
// latest check passed: one that keeps failing is left to the tier interval.
func (s *AutoSelector) recoveringLocked() adapter.Outbound {
	current := s.selectedTCP.Load()
	if s.strategy != StrategyPriority || s.pinnedTag != "" || current == nil {
		return nil
	}
	top := s.priority[current.Tag()]
	for _, node := range s.ranked {
		if node.tier != tierHealthy || node.priority >= top {
			continue
		}
		if health, loaded := s.members[node.tag]; loaded && health.streak() > 0 {
			return s.outbounds[node.tag]
		}
	}
	return nil
}

// confirmRecovery checks a recovering member at the watch rate, so moving back up takes failback_checks watch
// intervals rather than as many rounds.
func (s *AutoSelector) confirmRecovery(detour adapter.Outbound) {
	startedAt := time.Now()
	value, err := s.probe(detour)
	if value == rttFailed && isLocalNetworkError(err) {
		go s.assessOutage()
		return
	}
	now := time.Now()
	s.access.Lock()
	defer s.access.Unlock()
	health, loaded := s.members[detour.Tag()]
	if !loaded || startedAt.Before(health.networkAt) {
		return
	}
	health.put(value, now)
	if err != nil {
		health.lastDialErr = err.Error()
	} else {
		health.lastDialErr = ""
		health.clearCooldown()
	}
	s.evaluateLocked(now)
}

// roundBatch picks the members to probe this round: the whole active tier, plus
// the next slice of the bench rotation so every member is covered once per
// benchInterval. An urgent round — the first one, a recovery check, or a round
// pulled forward because something just broke — takes the active tier only, so
// the answer arrives in one probe time instead of behind a bench sweep.
func (s *AutoSelector) roundBatch(urgent bool) []string {
	s.access.Lock()
	defer s.access.Unlock()

	now := time.Now()
	batch := make([]string, 0, len(s.activeSet)+8)
	seen := make(map[string]bool, len(s.activeSet)+8)
	for _, node := range s.ranked {
		if !s.activeSet[node.tag] || seen[node.tag] {
			continue
		}
		seen[node.tag] = true
		if !urgent && s.passiveCoveredLocked(node.tag, now) {
			continue
		}
		batch = append(batch, node.tag)
	}
	if urgent || len(s.benchOrder) == 0 {
		return batch
	}

	benchTotal := len(s.benchOrder)
	roundsPerCycle := int(s.benchInterval / s.interval)
	if roundsPerCycle < 1 {
		roundsPerCycle = 1
	}
	perRound := (benchTotal + roundsPerCycle - 1) / roundsPerCycle
	for i := 0; i < perRound; i++ {
		tag := s.benchOrder[s.benchIdx%benchTotal]
		s.benchIdx = (s.benchIdx + 1) % benchTotal
		if seen[tag] {
			continue
		}
		seen[tag] = true
		batch = append(batch, tag)
	}
	return batch
}

type probeResult struct {
	tag       string
	value     time.Duration
	err       error
	at        time.Time
	startedAt time.Time
}

// runRound reports false only when it probed members and none answered.
func (s *AutoSelector) runRound(urgent bool) bool {
	batch := s.roundBatch(urgent)
	if len(batch) == 0 {
		return true
	}
	startedAt := time.Now()
	results := s.probeBatch(batch, urgent)
	if len(results) == 0 {
		return true
	}
	s.commitRound(results, startedAt)
	return s.answered(results)
}

// sweepStale probes every member not yet probed since the last network change. The urgent round after a change only
// covers the active tier, and the bench rotation can take half an hour, yet a member that works only on the new
// network is exactly the one the old ranking left on the bench. It commits a batch at a time, so a working member
// is picked as soon as it answers. At most once per bench interval, so a flapping network costs at most twice the
// steady probing; held while the screen is off, and resumed after a suspension.
func (s *AutoSelector) sweepStale() {
	if isScreenOff() || s.pause.IsPaused() {
		return
	}
	s.access.Lock()
	if !s.sweepPending || s.suspended || !s.lastSweepAt.IsZero() && time.Since(s.lastSweepAt) < s.benchInterval {
		s.access.Unlock()
		return
	}
	s.sweepPending = false
	var stale []string
	for _, node := range s.ranked {
		if health, loaded := s.members[node.tag]; loaded && !health.lastProbe.After(health.networkAt) {
			stale = append(stale, node.tag)
		}
	}
	s.access.Unlock()
	if len(stale) > 0 {
		s.logger.Debug("auto-selector: network changed, probing ", len(stale), " members not yet checked on it")
	}
	for len(stale) > 0 {
		batch := stale[:min(len(stale), s.concurrency)]
		stale = stale[len(batch):]
		startedAt := time.Now()
		if results := s.probeBatch(batch, true); len(results) > 0 {
			s.commitRound(results, startedAt)
		}
		select {
		case <-s.close:
			return
		default:
		}
		if s.isSuspended() || s.pause.IsPaused() {
			s.access.Lock()
			s.sweepPending = true
			s.access.Unlock()
			return
		}
	}
	s.access.Lock()
	s.lastSweepAt = time.Now()
	s.access.Unlock()
}

func (s *AutoSelector) probeBatch(batch []string, urgent bool) []probeResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]probeResult, 0, len(batch))
		limiter = make(chan struct{}, s.concurrency)
	)
	// Spread probes over the round so a 300-member group never bursts. Urgent
	// rounds skip the jitter: we want a usable answer immediately.
	spread := s.interval / 2
	for _, tag := range batch {
		detour, loaded := s.outbounds[tag]
		if !loaded {
			continue
		}
		wg.Add(1)
		go func(tag string, detour adapter.Outbound) {
			defer wg.Done()
			if !urgent && spread > 0 {
				delay := time.Duration(rand.Int63n(int64(spread)))
				select {
				case <-time.After(delay):
				case <-s.close:
					return
				}
				// The round began before the device or network paused; these members wait for the next one.
				if s.pause.IsPaused() {
					return
				}
			}
			select {
			case limiter <- struct{}{}:
			case <-s.close:
				return
			}
			defer func() { <-limiter }()

			s.access.Lock()
			s.probesInFlight++
			s.access.Unlock()
			startedAt := time.Now()
			value, err := s.probe(detour)
			s.access.Lock()
			s.probesInFlight--
			s.access.Unlock()

			mu.Lock()
			results = append(results, probeResult{tag: tag, value: value, err: err, at: time.Now(), startedAt: startedAt})
			mu.Unlock()
		}(tag, detour)
	}
	wg.Wait()
	return results
}

func (s *AutoSelector) probe(detour adapter.Outbound) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.probeTimeout)
	defer cancel()
	delay, err := warmURLTest(ctx, s.link, detour)
	if err != nil {
		return rttFailed, err
	}
	return delay, nil
}

const probeDrainLimit = 64 * 1024

// warmURLTest times a second request on the connection the first one opened, so the
// proxy handshake stays out of the sample.
func warmURLTest(ctx context.Context, link string, detour N.Dialer) (time.Duration, error) {
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return detour.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	_, err := timeRequest(ctx, &client, link)
	if err != nil {
		return 0, err
	}
	return timeRequest(ctx, &client, link)
}

func timeRequest(ctx context.Context, client *http.Client, link string) (time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	delay := time.Since(start)
	// The transport reuses a connection only once its body was read to EOF.
	_, _ = io.CopyN(io.Discard, response.Body, probeDrainLimit)
	response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return 0, E.New("unexpected status: ", response.Status)
	}
	return delay, nil
}

// commitRound decides whether a round's failures describe the servers or the
// local network, then either records or discards them. Successes always commit:
// one working member proves the network is up.
func (s *AutoSelector) commitRound(results []probeResult, startedAt time.Time) {
	var succeeded, failed, localErrors int
	for _, result := range results {
		if result.value == rttFailed {
			failed++
			if isLocalNetworkError(result.err) {
				localErrors++
			}
		} else {
			succeeded++
		}
	}

	// Members that went into this round with a clean record and came out of it
	// failing. Servers do not break in synchronised batches; a network does, so
	// this is the signal that catches a link dying *during* a round — where
	// probes that already landed keep succeeded above zero and every whole-round
	// rule below stays silent while good members collect failures.
	brokeTogether := 0
	s.access.Lock()
	for _, result := range results {
		if result.value != rttFailed {
			continue
		}
		health, loaded := s.members[result.tag]
		if !loaded {
			continue
		}
		if stats := health.stats(result.at); stats.All > 0 && stats.Fail == 0 {
			brokeTogether++
		}
	}
	s.access.Unlock()

	outage := false
	if failed > 0 {
		switch {
		case s.networkInterfaceDown():
			outage = true
		case succeeded == 0 && localErrors*2 >= failed:
			// A pooled group reaches members nobody has tested, and one behind a missing address family fails like a dead link.
			outage = s.poolSize == 0 || !s.connectivityOK(true)
		case succeeded == 0 && failed >= outageProbeQuorum:
			// A whole round failing is suspicious but not proof — a subscription
			// can genuinely expire. Only an independent check may conclude.
			outage = !s.connectivityOK(true) || !s.upstreamOK(true)
		case brokeTogether >= outageProbeQuorum:
			outage = !s.connectivityOK(true) || !s.upstreamOK(true)
		}
	}

	// A member answering is proof the link is up, and outranks every heuristic above.
	if outage && succeeded > 0 && s.isSuspended() {
		outage = false
	}

	now := time.Now()
	if outage {
		s.enterSuspended(now, startedAt)
		return
	}

	s.access.Lock()
	for _, result := range results {
		health, loaded := s.members[result.tag]
		if !loaded || result.startedAt.Before(health.networkAt) {
			// A probe that began before the last network change measured the old one.
			continue
		}
		if result.err != nil && isLocalNetworkError(result.err) {
			// This probe never reached the server, so it says nothing about the
			// member. Recording it would let a flaky local stack bury members it
			// never actually asked anything.
			health.lastDialErr = result.err.Error()
			continue
		}
		health.put(result.value, result.at)
		if result.err != nil {
			health.lastDialErr = result.err.Error()
		} else if result.value != rttFailed {
			health.lastDialErr = ""
			// A probe is a real dial, so it outdates the penalty the member is serving.
			health.clearCooldown()
		}
	}
	s.roundsCompleted++
	s.lastRoundAt = now
	// Reaching here at all means the outage assessment cleared: the local
	// network is demonstrably usable, whatever the members did.
	wasSuspended := s.suspended
	sweep := wasSuspended && s.sweepPending
	s.suspended = false
	s.suspendedSince = time.Time{}
	s.evaluateLocked(now)
	s.access.Unlock()

	if wasSuspended {
		s.logger.Info("auto-selector: local network recovered, resuming health checks")
	}
	if sweep {
		// The network changed while suspended; the loop sweeps after its next round.
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
}

func (s *AutoSelector) networkInterfaceDown() bool {
	return s.defaultInterfaceIndex() < 0
}

// defaultInterfaceIndex is -1 when the OS reports no route; the index lets recovery spot a
// different network appearing.
func (s *AutoSelector) defaultInterfaceIndex() int {
	if s.network == nil {
		return 0
	}
	iif := s.network.DefaultNetworkInterface()
	if iif == nil {
		return -1
	}
	return iif.Index
}

// connectivityOK probes the configured connectivity URL *without* the proxy.
// Verdicts are cached briefly and concurrent callers share one probe.
func (s *AutoSelector) connectivityOK(force bool) bool {
	if s.connectURL == "" {
		return !s.networkInterfaceDown()
	}
	s.connAccess.Lock()
	defer s.connAccess.Unlock()
	age := time.Since(s.connCheckedAt)
	if age < connectivityTTL && !force {
		return s.connOK
	}
	// A verdict that landed while this caller waited for the lock is fresh
	// enough even for a forced check — concurrent callers share one probe.
	if age < time.Second {
		return s.connOK
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.probeTimeout)
	defer cancel()
	_, err := urltest.URLTest(ctx, s.connectURL, N.SystemDialer)
	s.connOK = err == nil
	s.connCheckedAt = time.Now()
	return s.connOK
}

// upstreamOK probes the test URL through the upstream alone, cached like connectivityOK.
func (s *AutoSelector) upstreamOK(force bool) bool {
	if s.upstream == nil {
		return true
	}
	s.upstreamAccess.Lock()
	defer s.upstreamAccess.Unlock()
	age := time.Since(s.upstreamCheckedAt)
	if age < connectivityTTL && !force {
		return s.upstreamAlive
	}
	if age < time.Second {
		return s.upstreamAlive
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.probeTimeout)
	defer cancel()
	_, err := warmURLTest(ctx, s.link, s.upstream)
	s.upstreamAlive = err == nil
	s.upstreamCheckedAt = time.Now()
	return s.upstreamAlive
}

func (s *AutoSelector) isSuspended() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.suspended
}

// enterSuspended freezes the ranking and undoes the damage the outage already
// did: failure samples and dial cooldowns taken from `since` onward are erased,
// so a dropped wifi cannot mark a healthy pool dead.
//
// `since` is the start of the round that raised the alarm, or zero when the
// alarm came from the dial path. A round is the unit that matters: probes are
// deliberately spread over half the interval, so with an interval of minutes the
// fixed rollback window covers only the tail of a round and would leave the
// earlier failures — recorded while the network was already dying — in place.
// The window is still the floor, since it also has to cover the dial path.
func (s *AutoSelector) enterSuspended(now time.Time, since time.Time) {
	s.access.Lock()
	if s.suspended {
		s.access.Unlock()
		return
	}
	s.suspended = true
	s.suspendedSince = now
	since = rollbackSince(now, since)
	rolledSamples, rolledCooldowns := s.rollbackLocked(since)
	s.access.Unlock()

	s.logger.Warn("auto-selector: local network is down, suspending health checks (rolled back ",
		rolledSamples, " samples, ", rolledCooldowns, " cooldowns)")
	go s.recoveryLoop()
}

// rollbackLocked erases what was held against the members from since onward and reports how much that was.
func (s *AutoSelector) rollbackLocked(since time.Time) (samples int, cooldowns int) {
	for _, health := range s.members {
		samples += health.rollbackFailuresSince(since)
		if health.clearCooldownSince(since) {
			cooldowns++
		}
		health.stall.rollbackSince(since)
	}
	s.rollbackPassiveLocked(since)
	return
}

// recoveryLoop runs only while suspended, polling the local network far more
// often than the normal probe interval so recovery is not delayed by a minute.
//
// The connectivity URL and the upstream lead until osResumeGrace, then the OS
// route alone; an optimistic probe answering overrules all of them.
func (s *AutoSelector) recoveryLoop() {
	ticker := time.NewTicker(recoveryInterval)
	defer ticker.Stop()
	pauseCallback := pause.RegisterTicker(s.pause, ticker, recoveryInterval, nil)
	defer s.pause.UnregisterCallback(pauseCallback)
	backoff := recoveryInterval
	var (
		lastAttempt    time.Time
		lastOptimistic time.Time
		lastIteration  time.Time
		lastIndex      = -1
	)
	for {
		select {
		case <-s.close:
			return
		case <-ticker.C:
		}
		if !s.isSuspended() {
			return
		}
		if s.isIdle() {
			continue
		}
		now := time.Now()
		if !sleepDue(lastIteration, now, recoveryInterval, sleepRecoveryInterval) {
			continue
		}
		lastIteration = now
		index := s.defaultInterfaceIndex()
		if index < 0 {
			backoff = recoveryInterval
			lastAttempt = time.Time{}
			lastIndex = -1
		} else if index != lastIndex {
			// A different default interface is a real change in network state, not just elapsed time.
			lastIndex = index
			backoff = recoveryInterval
			lastAttempt = time.Time{}
		}

		ready := index >= 0
		if ready && s.suspendedFor(now) < osResumeGrace {
			ready = (s.connectURL == "" || s.connectivityOK(true)) && s.upstreamOK(true)
		}
		if !ready {
			// Both signals can be wrong while a member still works, so keep asking a few.
			if lastOptimistic.IsZero() || now.Sub(lastOptimistic) >= optimisticProbeInterval {
				lastOptimistic = now
				s.optimisticRound()
				if !s.isSuspended() {
					return
				}
			}
			continue
		}

		if !lastAttempt.IsZero() && now.Sub(lastAttempt) < backoff {
			continue
		}
		lastAttempt = now
		s.runRound(true)
		if !s.isSuspended() {
			return
		}
		// Link up but nothing answered: keep asking, just not every five seconds forever.
		if backoff < s.interval {
			backoff = min(backoff*2, s.interval)
		}
	}
}

func (s *AutoSelector) suspendedFor(now time.Time) time.Duration {
	s.access.Lock()
	defer s.access.Unlock()
	if s.suspendedSince.IsZero() {
		return 0
	}
	return now.Sub(s.suspendedSince)
}

// optimisticRound commits only successes: a failure while the link is believed down says
// nothing about the member and would bury a healthy pool.
func (s *AutoSelector) optimisticRound() {
	batch := s.optimisticBatch()
	if len(batch) == 0 {
		return
	}
	startedAt := time.Now()
	succeeded := make([]probeResult, 0, len(batch))
	for _, result := range s.probeBatch(batch, true) {
		if result.value != rttFailed {
			succeeded = append(succeeded, result)
		}
	}
	if len(succeeded) == 0 {
		return
	}
	s.commitRound(succeeded, startedAt)
}

// optimisticBatch rotates through the ranking, so genuinely dead top members do not hide a
// working one further down.
func (s *AutoSelector) optimisticBatch() []string {
	s.access.Lock()
	defer s.access.Unlock()
	if len(s.ranked) == 0 {
		return nil
	}
	size := min(optimisticProbeSize, len(s.ranked))
	batch := make([]string, 0, size)
	for i := 0; i < size; i++ {
		// Modulo on read, since the ranking can shrink between rounds.
		s.optimisticIdx %= len(s.ranked)
		batch = append(batch, s.ranked[s.optimisticIdx].tag)
		s.optimisticIdx++
	}
	return batch
}

// ------------------------------------------------------------- evaluation ---

// evaluateLocked re-ranks every member and updates the selection. Caller holds
// s.access.
func (s *AutoSelector) evaluateLocked(now time.Time) {
	byPriority := s.strategy == StrategyPriority
	var carrying []string
	for _, detour := range []adapter.Outbound{s.selectedTCP.Load(), s.selectedUDP.Load()} {
		if detour != nil {
			carrying = append(carrying, detour.Tag())
		}
	}
	pool := s.poolTags()
	nodes := make([]*rankedNode, 0, len(pool))
	byTag := make(map[string]*rankedNode, len(pool))
	for _, tag := range pool {
		health, loaded := s.members[tag]
		if !loaded {
			continue
		}
		stats := health.stats(now)
		node := &rankedNode{tag: tag, stats: stats, latency: stats.Average}
		if stats.Min > 0 && common.Contains(carrying, tag) {
			node.latency = stats.Min
		}
		node.tier = health.tier(stats, now)
		node.slow = s.maxRTT > 0 && node.tier == tierHealthy && node.latency >= s.maxRTT
		node.unproven = s.stallCheck && !health.stall.passed()
		if s.passive {
			node.suspect = health.passive.suspect(now)
		}
		if byPriority {
			node.priority = s.priority[tag]
			// The fail-back gate is for moving to a member; one already carrying traffic keeps its place.
			node.settled = common.Contains(carrying, tag) || health.settled(now, s.failbackChecks, s.failbackDelay)
		}
		nodes = append(nodes, node)
		byTag[tag] = node
	}
	// Preserve the previous ordering as the tie-break prior so equal members do
	// not shuffle between rounds.
	prior := make(map[string]int, len(s.ranked))
	for i, node := range s.ranked {
		prior[node.tag] = i
	}
	ordered := make([]*rankedNode, len(nodes))
	copy(ordered, nodes)
	stableByPrior(ordered, prior)
	sortNodes(ordered, byPriority)
	s.ranked = ordered

	eligible := make([]*rankedNode, 0, len(ordered))
	for _, node := range ordered {
		if s.qualifies(node) {
			eligible = append(eligible, node)
		}
	}
	qualified := applyBaselines(eligible, s.baselines, s.expected)
	qualifiedTags := make([]string, 0, len(qualified))
	for _, node := range qualified {
		qualifiedTags = append(qualifiedTags, node.tag)
	}
	balancedSetChanged := s.balance && s.pinnedTag == "" && !slices.Equal(qualifiedTags, s.qualified)
	s.qualified = qualifiedTags
	if balancedSetChanged {
		s.notifyReferences()
	}
	s.updateSelectionLocked(qualified, byTag, now)
	s.refreshActiveSetLocked()
	s.checkStallsLocked(byTag, now)
}

func (s *AutoSelector) qualifies(node *rankedNode) bool {
	if node.tier != tierHealthy || node.suspect || node.slow {
		return false
	}
	return node.stats.FailRatio() <= s.failTolerance
}

// failing reports whether the member being left is failing, not merely slow: only then are its connections dropped.
func (s *AutoSelector) failing(byTag map[string]*rankedNode, detour adapter.Outbound) bool {
	if detour == nil {
		return false
	}
	node, loaded := byTag[detour.Tag()]
	return !loaded || node.tier != tierHealthy || node.suspect || node.stats.FailRatio() > s.failTolerance
}

// refreshActiveSetLocked runs after the selection is settled: under the priority strategy every member above the
// tier in use is probed at the tier interval, since those are what the group moves back up to.
func (s *AutoSelector) refreshActiveSetLocked() {
	s.activeSet = make(map[string]bool, s.activeSize)
	for i := 0; i < len(s.ranked) && i < s.activeSize; i++ {
		s.activeSet[s.ranked[i].tag] = true
	}
	current := s.selectedTCP.Load()
	if s.strategy != StrategyPriority || current == nil {
		return
	}
	top := s.priority[current.Tag()]
	for _, node := range s.ranked {
		if s.priority[node.tag] < top {
			s.activeSet[node.tag] = true
		}
	}
}

func (s *AutoSelector) updateSelectionLocked(qualified []*rankedNode, byTag map[string]*rankedNode, now time.Time) {
	s.updateNetworkSelectionLocked(N.NetworkTCP, qualified, byTag, now)
	s.updateNetworkSelectionLocked(N.NetworkUDP, qualified, byTag, now)
}

func (s *AutoSelector) updateNetworkSelectionLocked(network string, qualified []*rankedNode, byTag map[string]*rankedNode, now time.Time) {
	// A user's pick outranks the measurements while it is healthy — that is the
	// whole point of pinning one of several members that measure alike. It falls
	// through to the ranking the moment it is not, and comes back on its own.
	if pinned := s.pinnedFor(network, byTag); pinned != nil {
		if current := s.selectedFor(network); current == nil || current.Tag() != pinned.Tag() {
			s.setSelectedLocked(pinned, network, "pinned by user", now, s.failing(byTag, current))
		}
		return
	}

	candidates := make([]*rankedNode, 0, len(qualified))
	for _, node := range qualified {
		if detour, loaded := s.outbounds[node.tag]; loaded && common.Contains(detour.Network(), network) {
			candidates = append(candidates, node)
		}
	}
	current := s.selectedFor(network)
	currentTier := tierCooldown
	if current != nil {
		if node, loaded := byTag[current.Tag()]; loaded {
			currentTier = node.tier
		}
	}

	// Traffic only moves to members that passed the stall check. While none has, one that still answers keeps it.
	proven := common.Filter(candidates, func(node *rankedNode) bool { return !node.unproven })
	if len(proven) > 0 {
		candidates = proven
	} else if len(candidates) > 0 && (currentTier == tierHealthy || currentTier == tierStalled) {
		return
	}

	if len(candidates) == 0 {
		// Nothing qualified for this network. Keep whatever we have if it still
		// looks usable, else fall back to the best ranked member that supports
		// it, however poor.
		if currentTier == tierHealthy {
			return
		}
		for _, node := range s.ranked {
			if node.tier == tierCooldown {
				continue
			}
			if currentTier == tierStalled && node.tier != tierHealthy {
				// It still answers, which is as much as the rest can promise.
				return
			}
			if detour, loaded := s.outbounds[node.tag]; loaded && common.Contains(detour.Network(), network) {
				s.setSelectedLocked(detour, network, "fallback: no qualified member", now, true)
				return
			}
		}
		// Everything is cooling down, where an outage puts the whole pool: a penalised member
		// still beats none.
		for _, node := range s.ranked {
			if detour, loaded := s.outbounds[node.tag]; loaded && common.Contains(detour.Network(), network) {
				s.setSelectedLocked(detour, network, "fallback: every member is cooling down", now, true)
				return
			}
		}
		return
	}
	if s.strategy == StrategyPriority {
		s.updatePrioritySelectionLocked(network, candidates, byTag, current, now)
		return
	}

	// Incumbent stays unless a challenger beats it by more than the tolerance. Any qualifying incumbent counts, not only
	// one in the top expected, or noise that pushes it out of those few would cost it the selection. One that still
	// qualifies is only slower, so its open connections finish where they are.
	if current != nil {
		if node, loaded := byTag[current.Tag()]; loaded && s.qualifies(node) {
			if node.latency <= candidates[0].latency+s.tolerance {
				return
			}
			s.setSelectedLocked(s.outbounds[candidates[0].tag], network, "faster member", now, false)
			return
		}
	}
	s.setSelectedLocked(s.outbounds[candidates[0].tag], network, "best available", now, s.failing(byTag, current))
}

// updatePrioritySelectionLocked keeps a qualifying incumbent until a settled member of a higher tier exists, or
// within its own tier until a challenger beats it by the tolerance. Losing it takes the first candidate: candidates
// rank settled members first, so a member still proving its recovery is a last resort.
func (s *AutoSelector) updatePrioritySelectionLocked(network string, candidates []*rankedNode, byTag map[string]*rankedNode, current adapter.Outbound, now time.Time) {
	var incumbent *rankedNode
	if current != nil {
		if node, loaded := byTag[current.Tag()]; loaded && s.qualifies(node) {
			incumbent = node
		}
	}
	if incumbent == nil {
		s.setSelectedLocked(s.outbounds[candidates[0].tag], network, "best available", now, s.failing(byTag, current))
		return
	}
	var best *rankedNode
	for _, node := range candidates {
		if node.priority < incumbent.priority && node.settled {
			s.setSelectedLocked(s.outbounds[node.tag], network, "back to a higher priority", now, false)
			return
		}
		if best == nil && node.priority == incumbent.priority {
			best = node
		}
	}
	if best == nil || incumbent.latency <= best.latency+s.tolerance {
		return
	}
	s.setSelectedLocked(s.outbounds[best.tag], network, "faster member", now, false)
}

func (s *AutoSelector) selectedFor(network string) adapter.Outbound {
	if network == N.NetworkUDP {
		return s.selectedUDP.Load()
	}
	return s.selectedTCP.Load()
}

func (s *AutoSelector) setSelected(detour adapter.Outbound, network string, reason string) {
	s.access.Lock()
	s.setSelectedLocked(detour, network, reason, time.Now(), true)
	s.access.Unlock()
}

// setSelectedLocked moves the selection. interruptExisting says whether live
// connections on the old member should be torn down, which is a health decision
// and not something a routine balance rotation has any business doing.
func (s *AutoSelector) setSelectedLocked(detour adapter.Outbound, network string, reason string, now time.Time, interruptExisting bool) {
	if detour == nil {
		return
	}
	var previous adapter.Outbound
	if network == N.NetworkUDP {
		previous = s.selectedUDP.Swap(detour)
	} else {
		previous = s.selectedTCP.Swap(detour)
	}
	if previous == detour {
		return
	}
	s.lastSwitchAt = now
	s.lastSwitchReason = reason
	if network == N.NetworkTCP && s.Tag() != "" {
		if cacheFile := service.FromContext[adapter.CacheFile](s.ctx); cacheFile != nil {
			if err := cacheFile.StoreSelected(s.Tag(), detour.Tag()); err != nil {
				s.logger.Debug("auto-selector: store selected: ", err)
			}
		}
	}
	s.notifyReferences()
	if previous != nil && s.started {
		s.logger.Info("auto-selector: ", network, " ", previous.Tag(), " -> ", detour.Tag(), " (", reason, ")")
		if interruptExisting {
			s.interruptOwnLocked()
			s.attachedGroup.Interrupt(s.interruptExternalConnections)
		}
	}
}

// interruptOwnLocked closes the connections the group dialed itself. They report no passive outcome, since the
// selector closed them rather than their member.
func (s *AutoSelector) interruptOwnLocked() {
	s.interrupting.Store(true)
	s.interruptGroup.Interrupt(s.interruptExternalConnections)
	s.interrupting.Store(false)
}

// --------------------------------------------------------------- dialling ---

// pick returns the outbound to attempt next for a dial, skipping anything
// already tried on this dial. steered reports a member chosen on purpose rather
// than as the selection or its failover: a balanced pick, or a site moved off a
// member it failed on. A steered dial that succeeds leaves the selection alone.
func (s *AutoSelector) pick(network string, site string, tried map[string]bool) (detour adapter.Outbound, steered bool) {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()
	detour, steered = s.pickLocked(network, tried, now)
	if detour != nil && site != "" && s.passive {
		if other := s.steerSiteLocked(network, site, detour, tried, now); other != nil {
			return other, true
		}
	}
	return detour, steered
}

// pickLocked walks selection -> qualified -> ranked, and only as a last resort
// reaches into members that are in cooldown.
func (s *AutoSelector) pickLocked(network string, tried map[string]bool, now time.Time) (adapter.Outbound, bool) {
	// Balancing and a pinned member are contradictory instructions; the explicit
	// one wins. Spreading traffic resumes by itself once the pin is released or
	// the member stops being healthy.
	balancing := s.balance && s.pinnedTag == ""
	if balancing && s.balanceMode == BalanceModeRotate && now.After(s.nextRotateAt) {
		s.rotateLocked(network, now)
	}
	if balancing && s.balanceMode == BalanceModeConnection {
		if detour := s.pickBalancedLocked(network, tried, now); detour != nil {
			return detour, true
		}
	}

	if current := s.selectedFor(network); current != nil && !tried[current.Tag()] {
		if health, loaded := s.members[current.Tag()]; !loaded || !health.inCooldown(now) {
			return current, false
		}
	}
	for _, tag := range s.qualified {
		if detour := s.usableLocked(tag, network, tried, now, false); detour != nil {
			return detour, false
		}
	}
	for _, node := range s.ranked {
		if detour := s.usableLocked(node.tag, network, tried, now, false); detour != nil {
			return detour, false
		}
	}
	// Everything is cooling down. Better to retry a penalised member than to
	// hand the client a failure.
	for _, node := range s.ranked {
		if detour := s.usableLocked(node.tag, network, tried, now, true); detour != nil {
			return detour, false
		}
	}
	return nil, false
}

func (s *AutoSelector) usableLocked(tag string, network string, tried map[string]bool, now time.Time, ignoreCooldown bool) adapter.Outbound {
	if tried[tag] {
		return nil
	}
	detour, loaded := s.outbounds[tag]
	if !loaded || !common.Contains(detour.Network(), network) {
		return nil
	}
	if !ignoreCooldown {
		if health, ok := s.members[tag]; ok && health.inCooldown(now) {
			return nil
		}
	}
	return detour
}

func (s *AutoSelector) pickBalancedLocked(network string, tried map[string]bool, now time.Time) adapter.Outbound {
	members := s.balanceSetLocked(network)
	if len(members) < 2 {
		return nil
	}
	candidates := make([]adapter.Outbound, 0, len(members))
	for _, tag := range members {
		if detour := s.usableLocked(tag, network, tried, now, false); detour != nil {
			candidates = append(candidates, detour)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	return candidates[rand.Intn(len(candidates))]
}

// balanceSetLocked is what balancing spreads over: the qualified members, only those that passed the stall check once
// any has, kept to the tier in use under the priority strategy so traffic never leaks into a lower one.
func (s *AutoSelector) balanceSetLocked(network string) []string {
	qualified := s.qualified
	if proven := common.Filter(qualified, func(tag string) bool { return s.members[tag].stall.passed() }); len(proven) > 0 {
		qualified = proven
	}
	current := s.selectedFor(network)
	if s.strategy != StrategyPriority || current == nil {
		return qualified
	}
	top := s.priority[current.Tag()]
	members := make([]string, 0, len(qualified))
	for _, tag := range qualified {
		if s.priority[tag] == top {
			members = append(members, tag)
		}
	}
	return members
}

// rotateLocked advances balance mode to the next qualified member. Rotating the
// whole selection (rather than picking per connection) keeps session affinity
// and keeps per-member traffic accounting exact.
//
// Nothing is interrupted: every member in the rotation is healthy, so live
// connections are left to finish where they started and only new ones follow the
// rotation. Tearing them down every balance_interval would make balancing far
// more disruptive than the failover it is not.
func (s *AutoSelector) rotateLocked(network string, now time.Time) {
	s.nextRotateAt = now.Add(s.balanceInterval)
	members := s.balanceSetLocked(network)
	if len(members) < 2 {
		return
	}
	current := s.selectedFor(network)
	start := 0
	if current != nil {
		for i, tag := range members {
			if tag == current.Tag() {
				start = i + 1
				break
			}
		}
	}
	for i := 0; i < len(members); i++ {
		tag := members[(start+i)%len(members)]
		if detour := s.usableLocked(tag, network, nil, now, false); detour != nil {
			s.setSelectedLocked(detour, network, "balance rotation", now, false)
			return
		}
	}
}

// noteDialResult feeds the dial signal. A failure demotes the member
// immediately so the very next attempt goes elsewhere; a success clears the
// penalty and promotes the member that actually worked, so Selected() — and with
// it traffic accounting — tracks reality. A steered dial chose its member on
// purpose, so its success promotes nothing.
func (s *AutoSelector) noteDialResult(detour adapter.Outbound, network string, site string, steered bool, err error) {
	now := time.Now()
	tag := detour.Tag()

	if err == nil {
		s.access.Lock()
		if health, loaded := s.members[tag]; loaded {
			health.reward(now)
		}
		delete(s.recentDialFails, tag)
		if current := s.selectedFor(network); !steered && (current == nil || current.Tag() != tag) {
			// The member we moved off just failed to dial, so its live
			// connections are already broken; honouring the interrupt setting
			// here gets clients off it instead of leaving them hanging.
			// Attached connections are spared, see AttachConnection.
			s.setSelectedLocked(detour, network, "failover succeeded", now, false)
			if current != nil && s.started {
				s.interruptOwnLocked()
			}
		}
		s.access.Unlock()
		return
	}

	if E.IsMulti(err, context.Canceled, net.ErrClosed) {
		// Abandoned rather than refused: the client went away, or a network reset closed the socket.
		return
	}
	if isLocalNetworkError(err) {
		// Nothing to learn about the member; go find out whether we still have
		// a network at all.
		go s.assessOutage()
		return
	}

	s.access.Lock()
	suspended := s.suspended
	if !suspended {
		if health, loaded := s.members[tag]; loaded {
			health.penalize(now, dialBackoff, err)
			// The cooldown moves traffic off at once; a suspicion outlasts it when the member keeps failing.
			if s.passive && s.notePassiveFailureLocked(health, site, now) {
				s.evaluateLocked(now)
			}
		}
		s.recentDialFails[tag] = now
		for failedTag, at := range s.recentDialFails {
			if now.Sub(at) > outageRollbackWindow {
				delete(s.recentDialFails, failedTag)
			}
		}
	}
	distinctFailures := len(s.recentDialFails)
	s.access.Unlock()

	if suspended {
		return
	}
	if distinctFailures >= dialOutageSuspicion {
		// Several different members failing at once is more likely to be this
		// machine than all of them dying together — verify out of band.
		go s.assessOutage()
	}
	// A real dial just failed on a member the ranking still rates highly, so the
	// ranking is out of date. Re-measure the active tier now rather than letting
	// traffic keep arriving at a member we already know is bad.
	s.requestRound()
}

func (s *AutoSelector) assessOutage() {
	if s.isSuspended() {
		return
	}
	if s.networkInterfaceDown() || (s.connectURL != "" && !s.connectivityOK(false)) || !s.upstreamOK(false) {
		// No round to scope the rollback to; the fixed window covers the dials
		// that raised the alarm.
		s.enterSuspended(time.Now(), time.Time{})
	}
}

func (s *AutoSelector) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP, N.NetworkUDP:
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	s.touch()
	tried := make(map[string]bool, s.dialRetries+1)
	var site string
	if s.passive {
		site = siteOf(ctx, destination)
	}
	var lastError error
	for attempt := 0; attempt <= s.dialRetries; attempt++ {
		detour, steered := s.pick(N.NetworkName(network), site, tried)
		if detour == nil {
			break
		}
		tried[detour.Tag()] = true
		conn, err := detour.DialContext(ctx, network, destination)
		if err == nil {
			s.noteDialResult(detour, N.NetworkName(network), site, steered, nil)
			if s.passive {
				conn = s.passiveConn(conn, detour.Tag(), site, N.NetworkName(network) == N.NetworkUDP)
			}
			return s.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
		}
		lastError = err
		s.noteDialResult(detour, N.NetworkName(network), site, steered, err)
		s.logger.DebugContext(ctx, "auto-selector: ", detour.Tag(), " failed: ", err)
		if ctx.Err() != nil {
			break
		}
	}
	if lastError == nil {
		lastError = E.New("no usable outbound")
	}
	return nil, lastError
}

func (s *AutoSelector) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.touch()
	tried := make(map[string]bool, s.dialRetries+1)
	var site string
	if s.passive {
		site = siteOf(ctx, destination)
	}
	var lastError error
	for attempt := 0; attempt <= s.dialRetries; attempt++ {
		detour, steered := s.pick(N.NetworkUDP, site, tried)
		if detour == nil {
			break
		}
		tried[detour.Tag()] = true
		conn, err := detour.ListenPacket(ctx, destination)
		if err == nil {
			s.noteDialResult(detour, N.NetworkUDP, site, steered, nil)
			if s.passive {
				conn = s.passivePacketConn(conn, detour.Tag(), site)
			}
			return s.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
		}
		lastError = err
		s.noteDialResult(detour, N.NetworkUDP, site, steered, err)
		if ctx.Err() != nil {
			break
		}
	}
	if lastError == nil {
		lastError = E.New("no usable outbound")
	}
	return nil, lastError
}

// DialFailed is the passive signal for members the router dials itself: Selected hands out flow outbounds and nested
// groups unwrapped, so their failures never pass through DialContext. A memberHandle's dial already did.
func (s *AutoSelector) DialFailed(detour adapter.Outbound, network string, err error) {
	if _, isHandle := detour.(*memberHandle); isHandle {
		return
	}
	member, loaded := s.outbounds[detour.Tag()]
	if !loaded {
		return
	}
	s.noteDialResult(member, network, "", false, err)
}

// memberHandle carries a member's identity, so routing, traffic accounting and the clash API see the member, while
// dialing through the group.
type memberHandle struct {
	adapter.Outbound
	selector *AutoSelector
}

func (h *memberHandle) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return h.selector.DialContext(ctx, network, destination)
}

func (h *memberHandle) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return h.selector.ListenPacket(ctx, destination)
}

func (h *memberHandle) IPOnly(metadata *adapter.InboundContext) bool {
	outbound, isIPOnly := h.Outbound.(adapter.IPOnlyOutbound)
	return isIPOnly && outbound.IPOnly(metadata)
}

// ------------------------------------------------------------ inspection ---

// URLTest forces a full sweep of every member and reports the delays, satisfying
// adapter.URLTestGroup so the clash API can drive it.
func (s *AutoSelector) URLTest(ctx context.Context) (map[string]uint16, error) {
	s.access.Lock()
	pool := s.poolTags()
	s.access.Unlock()
	startedAt := time.Now()
	results := s.probeBatch(pool, true)
	s.commitRound(results, startedAt)
	delays := make(map[string]uint16, len(results))
	for _, result := range results {
		if result.value == rttFailed {
			continue
		}
		delays[result.tag] = uint16(result.value / time.Millisecond)
	}
	return delays, nil
}

// PerformUpdateCheck re-ranks the members and refreshes the selection outside
// the round schedule, so a delay test driven through the clash API takes effect
// immediately instead of waiting for the next round.
func (s *AutoSelector) PerformUpdateCheck() {
	s.access.Lock()
	defer s.access.Unlock()
	s.evaluateLocked(time.Now())
}

func (s *AutoSelector) CheckOutbounds() {
	s.access.Lock()
	pool := s.poolTags()
	s.lastSearchAt = time.Time{}
	s.access.Unlock()
	s.touch()
	go func() {
		startedAt := time.Now()
		results := s.probeBatch(pool, true)
		s.commitRound(results, startedAt)
		if s.poolSize > 0 && !s.answered(results) {
			s.requestRound()
		}
	}()
}

func (s *AutoSelector) Status() AutoSelectorStatus {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()

	selectedTCP := ""
	if selected := s.selectedTCP.Load(); selected != nil {
		selectedTCP = selected.Tag()
	}
	selectedUDP := ""
	if selected := s.selectedUDP.Load(); selected != nil {
		selectedUDP = selected.Tag()
	}
	qualified := make(map[string]bool, len(s.qualified))
	for _, tag := range s.qualified {
		qualified[tag] = true
	}

	status := AutoSelectorStatus{
		Tag:              s.Tag(),
		Selected:         selectedTCP,
		SelectedUDP:      selectedUDP,
		Pinned:           s.pinnedTag,
		Strategy:         s.strategy,
		FailbackChecks:   s.failbackChecks,
		FailbackDelay:    s.failbackDelay,
		Passive:          s.passive,
		Balance:          s.balance,
		BalanceMode:      s.balanceMode,
		Suspended:        s.suspended,
		SuspendedSince:   s.suspendedSince,
		MembersTotal:     len(s.tags),
		MembersQualified: len(s.qualified),
		ProbesInFlight:   s.probesInFlight,
		RoundsCompleted:  s.roundsCompleted,
		LastRoundAt:      s.lastRoundAt,
		NextRoundAt:      s.nextRoundAt,
		LastSwitchAt:     s.lastSwitchAt,
		LastSwitchReason: s.lastSwitchReason,
	}
	switch {
	case s.suspended:
		status.Phase = "suspended"
	case !s.started:
		status.Phase = "starting"
	case s.isIdle():
		status.Phase = "idle"
	case s.searching:
		status.Phase = "searching"
	case s.roundsCompleted == 0:
		status.Phase = "probing"
	default:
		status.Phase = "ready"
	}
	for _, record := range s.sites {
		if record.member != "" && now.Sub(record.answered) < s.siteMemory {
			status.SitesRemembered++
		}
	}

	nodes := s.reportedLocked(now)
	status.Members = make([]AutoSelectorMemberStatus, 0, len(nodes))
	for rank, node := range nodes {
		health, loaded := s.members[node.tag]
		if !loaded {
			continue
		}
		stats := health.stats(now)
		recentAnswered, recentFailed := health.passive.recent(now)
		var suspectUntil time.Time
		if health.passive.suspect(now) {
			suspectUntil = health.passive.suspectUntil
		}
		if stats.All > 0 {
			status.MembersProbed++
		}
		if stats.Alive() {
			status.MembersAlive++
		}
		if health.inCooldown(now) {
			status.MembersCooldown++
		}
		status.Members = append(status.Members, AutoSelectorMemberStatus{
			Tag:           node.tag,
			Rank:          rank + 1,
			State:         node.state(),
			Selected:      node.tag == selectedTCP,
			SelectedUDP:   node.tag == selectedUDP,
			Qualified:     qualified[node.tag],
			Active:        s.activeSet[node.tag],
			AverageMs:     int(stats.Average / time.Millisecond),
			DeviationMs:   int(stats.Deviation / time.Millisecond),
			MinMs:         int(stats.Min / time.Millisecond),
			MaxMs:         int(stats.Max / time.Millisecond),
			Samples:       stats.All,
			Failures:      stats.Fail,
			Probes:        health.probes,
			DialTotal:     health.dialTotal,
			DialFail:      health.dialFailTotal,
			LastOK:        health.lastOK,
			LastProbe:     health.lastProbe,
			CooldownUntil: health.cooldownUntil,
			LastError:     health.lastDialErr,
			Priority:      s.priority[node.tag],
			Streak:        health.streak(),
			LastFailure:   health.lastFailure,

			FirstByteMs:     int(health.passive.firstByte / time.Millisecond),
			PassiveAnswered: health.passive.answered,
			PassiveFailed:   health.passive.failed,
			RecentAnswered:  recentAnswered,
			RecentFailed:    recentFailed,
			SuspectUntil:    suspectUntil,
		})
	}
	return status
}
