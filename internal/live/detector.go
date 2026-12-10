package live

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The states live detection is in, as the dashboard shows them.
const (
	StateActive      = "active"
	StateOff         = "off"
	StateUnsupported = "unsupported"
	StateStopped     = "stopped"
	StateStarting    = "starting"
)

// Status is how live detection is doing, which the agent sends the server
// with every report.
type Status struct {
	State  string    `json:"state"`
	Reason string    `json:"reason,omitempty"`
	Since  time.Time `json:"since"`
	Kernel string    `json:"kernel,omitempty"`
	// EventsLastHour counts the programs started, files written,
	// connections made and user ID, module and ptrace calls that the
	// watchers looked at in the last hour.
	EventsLastHour uint64 `json:"events_last_hour"`
	// Lost counts events the kernel dropped because the agent fell behind.
	Lost uint64 `json:"lost"`
	// Suppressed counts alerts left out over the rate limit.
	Suppressed uint64 `json:"suppressed"`
	// CPUPercent is the agent's CPU use over the last report, as a
	// percentage of one CPU, and MemoryBytes its resident memory.
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes uint64  `json:"memory_bytes"`
	// TestError says why the last "Send a test alert" couldn't run.
	TestError string `json:"test_error,omitempty"`
	// Allowed counts, by allowlist rule ID, the alerts skipped since the
	// last report because a rule expected them.
	Allowed map[int64]uint64 `json:"allowed,omitempty"`
	// Watched counts the chosen paths the watchers report writes to as
	// they happen; CheckOnly lists those only the periodic check looks at,
	// as the kernel had no room for them.
	Watched   int      `json:"watched,omitempty"`
	CheckOnly []string `json:"check_only,omitempty"`
}

// Limits on what the agent sends.
const (
	// dedupeWindow is how long the same alert is held back after it was
	// sent; repeats are counted and sent with the next one.
	dedupeWindow = 10 * time.Minute
	// maxAlertsPerMinute bounds what a machine under a noisy attack, or a
	// misbehaving program, can send.
	maxAlertsPerMinute = 30
	// maxPending bounds the alerts waiting for the server.
	maxPending = 500
	// unsupportedRetry is how long a machine that can't run it waits before
	// trying again.
	unsupportedRetry = 5 * time.Minute
	// recheckDelay is how long after a shell connects out its input and
	// output are looked at again, and maxRechecks how many may wait.
	recheckDelay = time.Second
	maxRechecks  = 64
)

type recheck struct {
	at    time.Time
	event Event
}

// Detector runs live detection for the agent.
type Detector struct {
	hostRoot string
	machine  Machine
	logf     func(format string, arguments ...any)

	mu        sync.Mutex
	status    Status
	enabled   bool
	changed   chan struct{}
	ready     chan struct{}
	pending   []Alert
	seen      map[string]*seenAlert
	minute    time.Time
	sentCount int
	minutes   [60]uint64
	minuteAt  int
	lastTotal uint64
	lastCPU   time.Duration
	lastUsage time.Time
	testAsked bool
	rechecks  []recheck
	allow     []Allow
	allowed   map[int64]uint64

	// watches are the paths chosen to watch; watchesChanged says the
	// watchers' filter and the periodic check's baseline need redoing.
	watches        []Watch
	watchesChanged bool
	// written holds the watched files the watchers alerted on since the
	// last periodic check, and packageRan whether a package manager ran
	// meanwhile, whose changes the check then doesn't report.
	written    map[string]bool
	packageRan bool

	containers containerNames
	cgroups    *cgroupIndex
}

type seenAlert struct {
	at      time.Time
	repeats int
}

// NewDetector prepares live detection; Run starts it.
func NewDetector(hostRoot string, logf func(format string, arguments ...any)) *Detector {
	return &Detector{
		hostRoot: hostRoot,
		machine:  newMachine(hostRoot),
		logf:     logf,
		// Off until the server says it's turned on for this machine.
		enabled: false,
		changed: make(chan struct{}, 1),
		ready:   make(chan struct{}, 1),
		seen:    map[string]*seenAlert{},
		cgroups: newCgroupIndex(hostRoot, dirInode),
		status:  Status{State: StateStarting, Since: time.Now().UTC(), Kernel: KernelRelease()},
	}
}

// Ready is signalled when alerts are waiting to be sent.
func (d *Detector) Ready() <-chan struct{} { return d.ready }

// SetEnabled turns detection on or off, as the server says.
func (d *Detector) SetEnabled(enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.enabled != enabled {
		d.enabled = enabled
		select {
		case d.changed <- struct{}{}:
		default:
		}
	}
}

// SetContainerLookup sets how the detector learns a container's name and
// image, which alerts from containers carry.
func (d *Detector) SetContainerLookup(lookup ContainerLookup) { d.containers.setLookup(lookup) }

// SetAllowlist sets the allowlist rules for this machine, as the server
// sends them.
func (d *Detector) SetAllowlist(rules []Allow) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.allow = rules
}

// skip reports whether an allowlist rule expects the alert, and counts it.
// The caller holds d.mu.
func (d *Detector) skip(alert Alert) bool {
	rule, ok := Allowed(d.allow, alert)
	if !ok {
		return false
	}
	if d.allowed == nil {
		d.allowed = map[int64]uint64{}
	}
	d.allowed[rule.ID]++
	return true
}

// SetWatches sets the paths chosen to watch on this machine, as the server
// sends them.
func (d *Detector) SetWatches(watches []Watch) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if sameWatches(d.watches, watches) {
		return
	}
	d.watches = append([]Watch(nil), watches...)
	d.watchesChanged = true
}

func sameWatches(a, b []Watch) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AskTest has the detector start the test program when it is active.
func (d *Detector) AskTest() {
	d.mu.Lock()
	d.testAsked = true
	d.mu.Unlock()
}

// Take returns the status and the alerts waiting to be sent, and forgets
// the alerts. Put them back with Return if sending fails. Alerts from
// containers get the container's name here, off the watchers' path, and
// those an allowlist rule then expects are skipped.
func (d *Detector) Take() (Status, []Alert) {
	d.mu.Lock()
	alerts := d.pending
	d.pending = nil
	d.mu.Unlock()
	d.containers.describe(alerts, time.Now())
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := alerts[:0]
	for _, alert := range alerts {
		if !d.skip(alert) {
			kept = append(kept, alert)
		}
	}
	d.refreshUsage()
	status := d.status
	status.EventsLastHour = 0
	for _, count := range d.minutes {
		status.EventsLastHour += count
	}
	status.Allowed, d.allowed = d.allowed, nil
	return status, kept
}

// Unsent puts back allowlist counts that couldn't be sent.
func (d *Detector) Unsent(status Status) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, count := range status.Allowed {
		if d.allowed == nil {
			d.allowed = map[int64]uint64{}
		}
		d.allowed[id] += count
	}
}

// Return puts back alerts that couldn't be sent.
func (d *Detector) Return(alerts []Alert) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending = append(alerts, d.pending...)
	if len(d.pending) > maxPending {
		d.status.Suppressed += uint64(len(d.pending) - maxPending)
		d.pending = d.pending[len(d.pending)-maxPending:]
	}
}

func (d *Detector) refreshUsage() {
	cpu, memory := selfUsage()
	now := time.Now()
	if !d.lastUsage.IsZero() {
		if elapsed := now.Sub(d.lastUsage); elapsed > 0 {
			d.status.CPUPercent = float64(cpu-d.lastCPU) / float64(elapsed) * 100
		}
	}
	d.lastCPU, d.lastUsage = cpu, now
	d.status.MemoryBytes = memory
}

func (d *Detector) setState(state, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.status.State != state || d.status.Reason != reason {
		d.status.State, d.status.Reason, d.status.Since = state, reason, time.Now().UTC()
	}
	select {
	case d.ready <- struct{}{}:
	default:
	}
}

// add queues alerts, holding back repeats and anything over the rate limit.
func (d *Detector) add(alerts []Alert, now time.Time) {
	if len(alerts) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Sub(d.minute) >= time.Minute {
		d.minute, d.sentCount = now, 0
	}
	queued := false
	for _, alert := range alerts {
		// Rules that need a container's name match here only once it's known;
		// Take checks again after naming it.
		if !alert.Test {
			d.containers.cached(&alert, now)
			if d.skip(alert) {
				continue
			}
		}
		key := alert.Rule + "\x00" + alert.Program + "\x00" + alert.Parent + "\x00" + alert.Path + "\x00" + alert.ContainerID
		// A reverse shell is one connection, whichever of its processes
		// (the shell, what started it, what it became) holds it.
		if alert.Rule == RuleReverseShell {
			key = alert.Rule + "\x00" + alert.Remote
		}
		if !alert.Test {
			if seen, ok := d.seen[key]; ok && now.Sub(seen.at) < dedupeWindow {
				seen.repeats++
				continue
			} else if ok {
				alert.Repeats = seen.repeats
			}
			if d.sentCount >= maxAlertsPerMinute {
				d.status.Suppressed++
				continue
			}
			d.sentCount++
			d.seen[key] = &seenAlert{at: now}
		}
		d.pending = append(d.pending, alert)
		queued = true
	}
	for key, seen := range d.seen {
		if now.Sub(seen.at) >= 2*dedupeWindow {
			delete(d.seen, key)
		}
	}
	if len(d.pending) > maxPending {
		d.status.Suppressed += uint64(len(d.pending) - maxPending)
		d.pending = d.pending[len(d.pending)-maxPending:]
	}
	if queued {
		select {
		case d.ready <- struct{}{}:
		default:
		}
	}
}

// count records the watchers' running total of events looked at, a minute
// at a time, for the last hour's count.
func (d *Detector) count(total uint64, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if total < d.lastTotal {
		d.lastTotal = 0
	}
	minute := int(now.Unix()/60) % len(d.minutes)
	if minute != d.minuteAt {
		d.minuteAt = minute
		d.minutes[minute] = 0
	}
	d.minutes[minute] += total - d.lastTotal
	d.lastTotal = total
}

// Run keeps live detection going until ctx ends: on while the server says
// so, restarted if it stops, and off otherwise.
func (d *Detector) Run(ctx context.Context) {
	for ctx.Err() == nil {
		d.mu.Lock()
		enabled := d.enabled
		d.mu.Unlock()
		if !enabled {
			// Off, though a machine that couldn't run it says so, so the
			// dashboard doesn't offer to turn it on.
			if reason := unsupportedReason(); reason != "" {
				d.setState(StateUnsupported, reason)
			} else {
				d.setState(StateOff, "")
			}
			select {
			case <-ctx.Done():
				return
			case <-d.changed:
			}
			continue
		}
		w, err := startWatcher(d.hostRoot)
		var unsupported ErrUnsupported
		switch {
		case errors.As(err, &unsupported):
			d.setState(StateUnsupported, unsupported.Reason)
			d.logf("Live detection can't run on this machine: %s", unsupported.Reason)
			// Tried again every few minutes, so mounting tracefs or granting
			// the capabilities takes effect without restarting the agent.
			if !d.wait(ctx, unsupportedRetry) {
				return
			}
			continue
		case err != nil:
			d.setState(StateStopped, "couldn't start: "+err.Error())
			d.logf("Live detection couldn't start, retrying in a minute: %v", err)
			if !d.wait(ctx, time.Minute) {
				return
			}
			continue
		}
		d.mu.Lock()
		d.lastTotal = 0
		d.mu.Unlock()
		d.setState(StateActive, "")
		d.logf("Live detection is active")
		err = d.watch(ctx, w)
		w.close()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			d.setState(StateStopped, err.Error())
			d.logf("Live detection stopped, restarting in a minute: %v", err)
			if !d.wait(ctx, time.Minute) {
				return
			}
		}
	}
}

// wait waits for delay, or less if the server turns detection off or on.
func (d *Detector) wait(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-d.changed:
		return true
	case <-time.After(delay):
		return true
	}
}

// watch reads events until ctx ends, detection is turned off, or the
// watchers fail.
func (d *Detector) watch(ctx context.Context, w eventSource) error {
	lastCount := time.Time{}
	d.mu.Lock()
	// The watchers start with the built-in paths only.
	d.watchesChanged = true
	d.mu.Unlock()
	var watches []Watch
	var baseline *snapshot
	nextCheck := time.Now().Add(time.Minute)
	checked := make(chan snapshot, 1)
	checking := false
	for ctx.Err() == nil {
		d.mu.Lock()
		if d.watchesChanged {
			d.watchesChanged = false
			watches = d.watches
			prefixes, left := kernelPaths(watches, w.slots())
			if err := w.setWatched(prefixes); err != nil {
				d.mu.Unlock()
				return err
			}
			d.status.Watched, d.status.CheckOnly = len(watches)-len(left), left
			// Paths added or removed: the next check takes a new baseline.
			baseline, nextCheck = nil, time.Now().Add(5*time.Second)
		}
		d.mu.Unlock()
		select {
		case <-d.changed:
			d.mu.Lock()
			enabled := d.enabled
			d.mu.Unlock()
			if !enabled {
				return nil
			}
		default:
		}
		timeout := 1000
		if len(d.rechecks) > 0 {
			timeout = 250
		}
		if err := w.poll(timeout, func(event Event) {
			now := time.Now()
			alerts := Evaluate(event, d.machine)
			if len(alerts) == 0 && event.Kind == KindWrite && len(watches) > 0 {
				if alert, ok := evaluateWatched(event, d.machine, watches); ok {
					alerts = []Alert{alert}
				}
			}
			d.noteForCheck(event, alerts)
			inContainers(event, alerts, d.machine, d.cgroups, now)
			d.add(alerts, now)
			if fromMemory(event, alerts) {
				w.mark(event.PID)
			}
			if needsRecheck(event, alerts) && len(d.rechecks) < maxRechecks {
				d.rechecks = append(d.rechecks, recheck{at: now.Add(recheckDelay), event: event})
			}
		}); err != nil {
			return err
		}
		now := time.Now()
		select {
		case found := <-checked:
			checking = false
			d.checked(baseline, found, watches, now)
			baseline = &found
		default:
		}
		if len(watches) > 0 && !checking && !now.Before(nextCheck) {
			checking, nextCheck = true, now.Add(checkInterval)
			root, current := hostRootOr(d.hostRoot), watches
			go func() { checked <- takeSnapshot(root, current) }()
		}
		for len(d.rechecks) > 0 && !now.Before(d.rechecks[0].at) {
			alerts := Recheck(d.rechecks[0].event, d.machine)
			inContainers(d.rechecks[0].event, alerts, d.machine, d.cgroups, now)
			d.add(alerts, now)
			d.rechecks = d.rechecks[1:]
		}
		if now.Sub(lastCount) >= 5*time.Second {
			lastCount = now
			counters, err := w.counters()
			if err != nil {
				return err
			}
			d.count(counters.Execs+counters.Writes+counters.Connects+counters.Calls, now)
			d.mu.Lock()
			d.status.Lost = counters.Lost
			d.mu.Unlock()
		}
		d.mu.Lock()
		test := d.testAsked
		d.testAsked = false
		d.mu.Unlock()
		if test {
			err := runTestProgram(d.hostRoot)
			d.mu.Lock()
			d.status.TestError = ""
			if err != nil {
				d.status.TestError = err.Error()
			}
			d.mu.Unlock()
			if err != nil {
				d.logf("Couldn't send a test alert: %v", err)
			}
		}
	}
	return nil
}

// noteForCheck remembers, for the next periodic check, the files the
// watchers alerted on and whether a package manager ran.
func (d *Detector) noteForCheck(event Event, alerts []Alert) {
	if event.Kind == KindExec && packageTools[event.Comm] {
		d.mu.Lock()
		d.packageRan = true
		d.mu.Unlock()
		return
	}
	if event.Kind != KindWrite || len(alerts) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.written == nil {
		d.written = map[string]bool{}
	}
	for _, alert := range alerts {
		if alert.Path != "" && len(d.written) < maxCheckedFiles {
			d.written[alert.Path] = true
		}
	}
}

// checked compares a periodic check with the one before and alerts on what
// changed. The first check after detection starts, or after the paths
// change, only takes the baseline; so does one after a package manager
// ran, as updates change files by the hundred.
func (d *Detector) checked(baseline *snapshot, found snapshot, watches []Watch, now time.Time) {
	d.mu.Lock()
	written, packageRan := d.written, d.packageRan
	d.written, d.packageRan = nil, false
	d.mu.Unlock()
	if baseline == nil || packageRan {
		return
	}
	d.add(checkAlerts(compareSnapshots(*baseline, found), watches, written, d.machine.User), now)
}

// eventSource is the watchers as watch uses them.
type eventSource interface {
	poll(timeoutMS int, handle func(Event)) error
	counters() (Counters, error)
	// mark marks a process for the watchers, which then report its
	// connections and mark the processes it starts.
	mark(pid uint32)
	// slots is how many chosen paths the watchers' filter takes, and
	// setWatched sets them, after the built-in ones.
	slots() int
	setWatched(prefixes []string) error
}
