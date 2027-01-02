package server

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"deaconguard/internal/admission"
	"deaconguard/internal/agentapi"
	"deaconguard/internal/audit"
	"deaconguard/internal/buildinfo"
	"deaconguard/internal/checks"
	"deaconguard/internal/live"
	"deaconguard/internal/scan"
	"deaconguard/internal/store"
	"deaconguard/internal/target"
	"deaconguard/internal/yararules"
)

const (
	// queuedScanTimeout fails a scan its agent has not picked up by then.
	queuedScanTimeout = time.Hour
	// agentScanTimeout fails a running agent scan that has sent nothing for that long.
	agentScanTimeout = 20 * time.Minute
	// maxAgentEvents bounds one events request.
	maxAgentEvents = 500
)

// agentHub hands queued scans to agents and collects their progress and results.
type agentHub struct {
	runner *runner
	// agentPort is the server's port only for agents, if it has one; agents
	// on other ports are told to move there.
	agentPort string
	mu        sync.Mutex
	// wakers wake an agent's waiting job request when a scan is queued for it.
	wakers map[string]chan struct{}
	// active holds agent scans this process handed out and has not finished.
	active map[string]*agentScan
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// presence logs agents connecting and going quiet.
	presence presence
	// clusterImages checks the images clusters run; nil leaves them unchecked.
	clusterImages scan.ClusterImages
	// nodeImages hears about the builds agents read from running
	// containers, so cluster scans needn't download them again.
	nodeImages func(host store.Host, report map[string]any)
	// onAdmission hears about each admission report's decisions, and
	// admissionImages answers for the images webhooks ask about.
	onAdmission     func(host store.Host, decisions []admission.Decision)
	admissionImages *admissionImages
	// onLive hears about each live detection report.
	onLive func(host store.Host, previous string, status live.Status, alerts []live.Alert)
}

type agentScan struct {
	host         store.Host
	log          *eventLog
	started      time.Time
	lastActivity time.Time
	finishing    bool
}

func newAgentHub(runner *runner) *agentHub {
	ctx, cancel := context.WithCancel(context.Background())
	return &agentHub{runner: runner, wakers: make(map[string]chan struct{}), active: make(map[string]*agentScan), ctx: ctx, cancel: cancel,
		presence: presence{seen: make(map[string]presenceEntry)}}
}

// start runs the janitor that fails scans agents never pick up or finish.
func (h *agentHub) start() {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-h.ctx.Done():
				return
			case <-ticker.C:
				h.expire()
			}
		}
	}()
}

func (h *agentHub) stop() {
	h.cancel()
	h.wg.Wait()
}

func (h *agentHub) expire() {
	expired, _ := store.ExpireQueuedScans(time.Now().Add(-queuedScanTimeout),
		fmt.Sprintf("the agent did not pick up the scan within %s; check that it is running", queuedScanTimeout))
	h.mu.Lock()
	busy := map[string]bool{}
	for _, active := range h.active {
		busy[active.host.ID] = true
	}
	h.mu.Unlock()
	h.presence.sweep(time.Now(), busy)
	// Nodes that left their cluster days ago, with their agents silent since.
	if removed, err := store.RemoveGoneNodes(time.Now()); err != nil {
		serverLog("", store.LogError, "Could not remove the nodes that left their clusters: %v", err)
	} else {
		for _, host := range removed {
			store.Audit("server", "host.remove", host.Address, "the node left its cluster; its agent was silent for 3 days", "")
			serverLog(host.ClusterID, store.LogInfo, "Removed %s: the node left the cluster and its agent was silent for 3 days", host.Address)
		}
	}
	for _, id := range expired {
		if record, err := store.GetScan(id); err == nil {
			serverLog(record.HostID, store.LogWarning, "The agent on %s did not pick up its scan within %s; check that it is running", record.Address, queuedScanTimeout)
		}
		if log := h.runner.logFor(id); log != nil {
			h.runner.publishFailure(id, log, "the agent did not pick up the scan")
		}
	}
	h.mu.Lock()
	var stale []string
	for id, active := range h.active {
		if !active.finishing && time.Since(active.lastActivity) > agentScanTimeout {
			stale = append(stale, id)
		}
	}
	h.mu.Unlock()
	for _, id := range stale {
		h.complete(id, nil, nil, fmt.Errorf("the agent stopped reporting for %s; it may have been restarted or lost its connection", agentScanTimeout))
	}
}

// disconnected ends what a host's agent was doing when its host was
// disconnected: its queued or running scan fails, and its waiting request
// for a job is answered with why.
func (h *agentHub) disconnected(hostID string) {
	message := "the host was disconnected: its enrollment token was revoked"
	if record, busy, err := store.UnfinishedScan(hostID); err == nil && busy {
		if _, active := h.activeScan(record.ID, store.Host{ID: hostID}); active {
			h.complete(record.ID, nil, nil, errors.New(message))
		} else if store.FailScan(record.ID, message) == nil {
			if log := h.runner.logFor(record.ID); log != nil {
				h.runner.publishFailure(record.ID, log, message)
			}
		}
	}
	h.wake(hostID)
}

// wake tells hostID's waiting job request that a scan was queued.
func (h *agentHub) wake(hostID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if waker, ok := h.wakers[hostID]; ok {
		close(waker)
		delete(h.wakers, hostID)
	}
}

func (h *agentHub) waiter(hostID string) <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	waker, ok := h.wakers[hostID]
	if !ok {
		waker = make(chan struct{})
		h.wakers[hostID] = waker
	}
	return waker
}

type agentContextKey struct{}

// authenticated admits requests carrying an enrolled agent's credential.
func (h *agentHub) authenticated(next func(http.ResponseWriter, *http.Request, store.Host)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		credential, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		hostID, secret, split := strings.Cut(credential, ".")
		if !found || !split {
			writeError(w, http.StatusUnauthorized, errors.New("agent credential required"))
			return
		}
		port := localPort(r)
		host, err := store.AuthenticateAgent(hostID, secret, limitText(r.Header.Get(agentapi.HeaderVersion), 64), remoteIP(r), port)
		if errors.Is(err, store.ErrUnknownAgent) {
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if r.Method == http.MethodPost {
			mediaType := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])
			if mediaType != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, errors.New("requests must use Content-Type: application/json"))
				return
			}
		}
		w.Header().Set(agentapi.HeaderServerVersion, buildinfo.Version)
		// An agent on another port is told about the agent port, so it can
		// move there. The server's own agent stays on the loopback address.
		if h.agentPort != "" && port != "" && port != h.agentPort && !isLoopbackIP(remoteIP(r)) {
			w.Header().Set(agentapi.HeaderAgentPort, h.agentPort)
		}
		next(w, r, host)
	}
}

// hello answers an agent checking that the agent port reaches this server.
func (h *agentHub) hello(w http.ResponseWriter, r *http.Request, host store.Host) {
	w.WriteHeader(http.StatusNoContent)
}

// localPort is the server port a request came in on.
func localPort(r *http.Request) string {
	address, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return ""
	}
	_, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return ""
	}
	return port
}

func isLoopbackIP(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.IsLoopback()
}

func (h *agentHub) enroll(limiter *failureLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		remote := remoteIP(r)
		if limiter.blocked("enroll", remote) {
			writeError(w, http.StatusTooManyRequests, errors.New("too many failed enrollment attempts; try again later"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		var request agentapi.EnrollRequest
		if !readJSON(w, r, &request) {
			return
		}
		if !store.ValidHostname(request.Hostname) {
			writeError(w, http.StatusBadRequest, errors.New("the agent reported an invalid hostname"))
			return
		}
		if request.Kind != "" && request.Kind != store.KindCluster {
			writeError(w, http.StatusBadRequest, errors.New("the agent reported an unknown kind"))
			return
		}
		name, err := store.CleanHostName(request.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		host, credential, err := store.EnrollAgent(request.Secret, store.AgentEnrollment{
			Kind: request.Kind, Hostname: request.Hostname, Name: name, Username: limitText(request.Username, 64), Version: limitText(request.Version, 64),
			OS: limitText(request.OS, 128), Remote: remote,
		})
		if errors.Is(err, store.ErrInvalidEnrollmentToken) {
			limiter.fail("enroll", remote)
			store.Audit("agent", "agent.enroll_failed", request.Hostname, err.Error(), remote)
			writeError(w, http.StatusUnauthorized, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		store.Audit("agent", "agent.enroll", host.Address, fmt.Sprintf("%s, DeaconGuard %s", request.OS, request.Version), remote)
		serverLog(host.ID, store.LogInfo, "Agent enrolled: %s (%s, DeaconGuard %s)", host.Address, limitText(request.OS, 128), limitText(request.Version, 32))
		writeJSON(w, http.StatusCreated, agentapi.EnrollResponse{HostID: host.ID, Credential: credential})
		h.auditNewMachine(host, request.Version)
		h.firstScan(host, request.Version)
	}
}

// auditNewMachine queues a handover audit of a machine that just enrolled,
// when admins turned that on and its agent can run one.
func (h *agentHub) auditNewMachine(host store.Host, version string) {
	on, err := store.AuditOnEnroll()
	if err != nil || !on || host.IsCluster() {
		return
	}
	if !agentapi.SupportsCheck(version, checks.Hardening) {
		serverLog(host.ID, store.LogWarning, "Not auditing %s on enrollment: its agent %s is older than 0.12.0", host.Address, version)
		return
	}
	record, err := h.runner.start(host, audit.ChecksFor(host.Kind), true)
	if err == nil {
		err = store.MarkAudit(record.ID)
	}
	if err != nil {
		serverLog(host.ID, store.LogError, "Could not audit %s on enrollment: %v", host.Address, err)
		return
	}
	store.Audit("server", "audit.start", host.Address, "new machine enrolled", "")
	serverLog(host.ID, store.LogInfo, "Audit of %s queued because it just enrolled", host.Address)
	h.wake(host.ID)
}

// firstScan scans the first machine that enrolls, once, with the
// recommended checks, so a new server shows results without anyone having
// to find Scan now. With the install script, that's the server's own
// machine, seconds after the install.
func (h *agentHub) firstScan(host store.Host, version string) {
	if host.IsCluster() {
		return
	}
	first, err := store.TakeFirstScan()
	if err != nil || !first {
		return
	}
	var selected []string
	for _, check := range checks.ForHost(host.Kind, checks.Recommended()) {
		if agentapi.SupportsCheck(version, check) {
			selected = append(selected, check)
		}
	}
	if len(selected) == 0 {
		return
	}
	if _, err := h.runner.start(host, selected, true); err != nil {
		if !errors.Is(err, errScanInProgress) {
			serverLog(host.ID, store.LogError, "Could not start the first scan of %s: %v", host.Address, err)
		}
		return
	}
	store.Audit("server", "scan.start", host.Address, "first machine enrolled: "+strings.Join(selected, ", "), "")
	serverLog(host.ID, store.LogInfo, "First scan of %s queued, with the recommended checks: %s", host.Address, strings.Join(selected, ", "))
	h.wake(host.ID)
}

// autoScanInterval is the least time between two automatic container scans
// of one host, so a machine that starts containers all the time isn't
// scanned all the time; clusterScanInterval is the same for a cluster's
// changes, which are checked within about a minute.
const (
	autoScanInterval    = 10 * time.Minute
	clusterScanInterval = time.Minute
)

// scanNewContainers queues a scan of a host's running containers when its
// agent saw new ones, or of a cluster when its cluster agent saw changes,
// and the host has that turned on. A scan already queued or running covers
// them. It reports whether the scan was deferred because the last one was
// recent, so the agent counts the changes again later.
func (h *agentHub) scanNewContainers(host store.Host, version string, count int) (deferred bool) {
	check, interval, what := checks.Containers, autoScanInterval, fmt.Sprintf("%d new running containers", count)
	if host.IsCluster() {
		check, interval, what = checks.Kubernetes, clusterScanInterval, plural(count, "change in the cluster", "changes in the cluster")
	}
	if !host.AutoScanContainers || !agentapi.SupportsCheck(version, check) {
		return false
	}
	if taken, err := store.TakeAutoScan(host.ID, time.Now(), interval); err != nil || !taken {
		return err == nil
	}
	if _, err := h.runner.start(host, []string{check}, true); err != nil {
		if !errors.Is(err, errScanInProgress) {
			serverLog(host.ID, store.LogError, "Could not scan %s for %s: %v", host.Address, what, err)
			return false
		}
		// The scan already running may have started before the changes.
		return true
	}
	store.Audit("server", "scan.start", host.Address, what, "")
	serverLog(host.ID, store.LogInfo, "Scan of %s queued: its agent saw %s", host.Address, what)
	h.wake(host.ID)
	return false
}

// job hands the agent its next queued scan, waiting up to JobWait for one.
func (h *agentHub) job(w http.ResponseWriter, r *http.Request, host store.Host) {
	if hostname := r.Header.Get(agentapi.HeaderHostname); store.ValidHostname(hostname) {
		store.UpdateAgentHost(host.ID, hostname, limitText(r.Header.Get(agentapi.HeaderUsername), 64), limitText(r.Header.Get(agentapi.HeaderOS), 128))
		host.Hostname = hostname
		if host.Name == "" {
			host.Address = hostname
		}
	}
	h.presence.checkIn(host)
	defer h.presence.checkIn(host)
	if count, err := strconv.Atoi(r.Header.Get(agentapi.HeaderNewContainers)); err == nil && count > 0 {
		if h.scanNewContainers(host, r.Header.Get(agentapi.HeaderVersion), count) {
			w.Header().Set(agentapi.HeaderChangesDeferred, "1")
		}
	}
	deadline := time.NewTimer(agentapi.JobWait)
	defer deadline.Stop()
	for {
		waker := h.waiter(host.ID)
		record, found, err := store.ClaimQueuedScan(host.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if found {
			h.begin(host, record)
			writeJSON(w, http.StatusOK, agentapi.Job{ScanID: record.ID, Checks: record.Checks, AllowSudo: host.AllowSudo})
			return
		}
		// Scans queued by the CLI do not wake the waiter, so look again every few seconds.
		select {
		case <-waker:
			if current, err := store.GetHost(host.ID); err == nil && current.Disconnected != nil {
				writeError(w, http.StatusUnauthorized, store.AgentDisconnected{Disconnection: *current.Disconnected})
				return
			}
		case <-time.After(3 * time.Second):
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		case <-h.ctx.Done():
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
}

func (h *agentHub) begin(host store.Host, record store.Scan) {
	log := h.runner.attach(host, record)
	log.add(scan.Event{Kind: "success", Phase: scan.PhaseConnect, Message: fmt.Sprintf("The agent on %s picked up the scan", host.Address)})
	serverLog(host.ID, store.LogInfo, "The agent on %s picked up scan %s", host.Address, record.ID)
	started, err := time.Parse(time.RFC3339, record.StartedAt)
	if err != nil {
		started = time.Now()
	}
	h.mu.Lock()
	h.active[record.ID] = &agentScan{host: host, log: log, started: started, lastActivity: time.Now()}
	h.mu.Unlock()
}

// activeScan returns the agent scan scanID if host is running it.
func (h *agentHub) activeScan(scanID string, host store.Host) (*agentScan, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	active, ok := h.active[scanID]
	if !ok || active.host.ID != host.ID || active.finishing {
		return nil, false
	}
	active.lastActivity = time.Now()
	return active, true
}

var agentEventKinds = map[string]bool{
	"phase": true, "command": true, "result": true, "info": true, "success": true, "warning": true, "error": true, "finding": true,
}

func (h *agentHub) events(w http.ResponseWriter, r *http.Request, host store.Host) {
	active, ok := h.activeScan(r.PathValue("id"), host)
	if !ok {
		writeError(w, http.StatusConflict, errors.New("this agent is not running that scan"))
		return
	}
	// Reporting on its scan is checking in too.
	h.presence.checkIn(host)
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var batch agentapi.Events
	if !readJSON(w, r, &batch) {
		return
	}
	if len(batch.Events) > maxAgentEvents {
		batch.Events = batch.Events[:maxAgentEvents]
	}
	for _, event := range batch.Events {
		if !agentEventKinds[event.Kind] {
			continue
		}
		active.log.add(scan.Event{
			Kind: event.Kind, Phase: limitText(event.Phase, 32), Message: limitText(event.Message, 400), Sudo: event.Sudo,
			Status: limitText(event.Status, 16), Severity: limitText(event.Severity, 16),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// agentReportKeys are the report fields an agent may set; package results are
// always evaluated by the server.
var agentReportKeys = []string{"os", "scanned_at", "checks_run", "check_results", "deaconguard_version"}

func (h *agentHub) result(w http.ResponseWriter, r *http.Request, host store.Host) {
	scanID := r.PathValue("id")
	if _, ok := h.activeScan(scanID, host); !ok {
		writeError(w, http.StatusConflict, errors.New("this agent is not running that scan"))
		return
	}
	h.presence.checkIn(host)
	r.Body = http.MaxBytesReader(w, r.Body, agentapi.MaxResultBytes)
	var result agentapi.Result
	if !readJSON(w, r, &result) {
		return
	}
	var failure error
	if result.Error != "" {
		failure = errors.New(limitText(result.Error, 1000))
	} else if result.Report == nil {
		failure = errors.New("the agent sent no report")
	}
	report := make(map[string]any)
	for _, key := range agentReportKeys {
		if value, ok := result.Report[key]; ok {
			report[key] = value
		}
	}
	report["host_id"], report["address"] = host.ID, host.Address
	w.WriteHeader(http.StatusAccepted)
	h.runner.wg.Add(1)
	go func() {
		defer h.runner.wg.Done()
		h.complete(scanID, report, result.Inventory, failure)
	}()
}

// complete evaluates an agent's packages and libraries, if it sent them, and
// finishes the scan.
func (h *agentHub) complete(scanID string, report map[string]any, inventory *target.Inventory, failure error) {
	h.mu.Lock()
	active, ok := h.active[scanID]
	if !ok || active.finishing {
		h.mu.Unlock()
		return
	}
	active.finishing = true
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.active, scanID)
		h.mu.Unlock()
	}()
	if failure == nil && inventory != nil {
		failure = scan.EvaluateInventory(report, *inventory, active.log.add)
	}
	if failure == nil {
		failure = scan.EvaluateLibraries(report, active.log.add)
	}
	if failure == nil {
		failure = scan.EvaluateContainers(report, active.log.add)
	}
	if failure == nil && h.nodeImages != nil {
		h.nodeImages(active.host, report)
	}
	if failure == nil {
		failure = scan.EvaluateKubernetes(report, active.log.add)
	}
	if failure == nil && h.clusterImages != nil {
		failure = scan.EvaluateClusterImages(report, active.log.add, h.clusterImages)
	}
	if failure == nil {
		linkClusterNodes(active.host, report)
	}
	h.runner.finish(active.host, scanID, active.log, report, failure, active.started)
}

func limitText(value string, limit int) string {
	value = strings.ToValidUTF8(value, "")
	if len(value) > limit {
		value = value[:limit]
	}
	return strings.ToValidUTF8(value, "")
}

// remoteIP is the address a request came from. Behind a trusted reverse
// proxy, such as a Kubernetes ingress controller, it is the address the
// proxy got the request from, from X-Forwarded-For; otherwise the header is
// ignored, since anyone can send it.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	proxies := trustedProxies.Load()
	if proxies == nil || !isTrustedProxy(*proxies, host) {
		return host
	}
	// Each proxy appends the address it got the request from, so the
	// client's is the last one a trusted proxy did not add.
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for index := len(forwarded) - 1; index >= 0; index-- {
		address, err := netip.ParseAddr(strings.TrimSpace(forwarded[index]))
		if err != nil {
			break
		}
		host = address.Unmap().String()
		if !isTrustedProxy(*proxies, host) {
			break
		}
	}
	return host
}

// trustedProxies are the networks whose X-Forwarded-For remoteIP believes.
var trustedProxies atomic.Pointer[[]netip.Prefix]

// SetTrustedProxies sets the networks of the reverse proxies in front of the
// dashboard, as CIDRs such as 10.42.0.0/16, or single addresses.
func SetTrustedProxies(networks []string) error {
	prefixes := make([]netip.Prefix, 0, len(networks))
	for _, network := range networks {
		network = strings.TrimSpace(network)
		if network == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			address, addressError := netip.ParseAddr(network)
			if addressError != nil {
				return fmt.Errorf("trusted proxy %q is not an address or a network such as 10.42.0.0/16", network)
			}
			prefix = netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen())
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	trustedProxies.Store(&prefixes)
	return nil
}

func isTrustedProxy(proxies []netip.Prefix, host string) bool {
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, prefix := range proxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// enrollmentTokenResponse is returned once, when a token is created: Token is
// the only copy of the secret.
type enrollmentTokenResponse struct {
	store.EnrollmentToken
	Token string `json:"token"`
	// Command installs the agent and enrolls it with Token, in one line.
	Command string `json:"command"`
}

type createTokenRequest struct {
	ServerURL string `json:"server_url"`
	// Reusable tokens enroll any number of machines for Days days.
	Reusable bool   `json:"reusable"`
	Days     int    `json:"days"`
	Name     string `json:"name"`
}

func (s *Server) createEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if !s.network {
		writeError(w, http.StatusConflict, errNeedsNetworkMode)
		return
	}
	var request createTokenRequest
	if !readJSON(w, r, &request) {
		return
	}
	request.ServerURL = strings.TrimSuffix(strings.TrimSpace(request.ServerURL), "/")
	if err := agentapi.ValidateServerURL(request.ServerURL); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	options := store.TokenOptions{Reusable: request.Reusable, Lifetime: time.Duration(request.Days) * 24 * time.Hour, Name: request.Name}
	token, secret, err := store.CreateEnrollmentToken(request.ServerURL, s.actor(r), options)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	encoded := agentapi.Token{ServerURL: request.ServerURL, Pin: s.pin, Secret: secret}.Encode()
	s.audit(r, "token.create", token.ID[:8], token.Describe())
	writeJSON(w, http.StatusCreated, enrollmentTokenResponse{EnrollmentToken: token, Token: encoded, Command: buildinfo.AgentInstallCommand(encoded)})
}

func (s *Server) listEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := store.ListEnrollmentTokens()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

// revokeEnrollmentToken revokes a token; with ?disconnect=1, the machines
// it enrolled are disconnected too.
func (s *Server) revokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	disconnect := r.URL.Query().Get("disconnect") == "1"
	token, disconnected, err := store.RevokeEnrollmentToken(r.PathValue("id"), s.actor(r), disconnect)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	detail := ""
	if len(disconnected) > 0 {
		names := make([]string, 0, len(disconnected))
		for _, host := range disconnected {
			names = append(names, host.Address)
			s.agents.disconnected(host.ID)
			serverLog(host.ID, store.LogWarning, "Disconnected %s: its enrollment token %s was revoked by %s", host.Address, token.ID[:8], s.actor(r))
		}
		detail = "disconnected " + strings.Join(names, ", ")
	}
	s.audit(r, "token.revoke", token.ID[:8], detail)
	if disconnected == nil {
		disconnected = []store.TokenHost{}
	}
	writeJSON(w, http.StatusOK, revokeResponse{EnrollmentToken: token, Disconnected: disconnected})
}

// revokeResponse is the revoked token, as before 1.21.0, with the hosts
// revoking it disconnected.
type revokeResponse struct {
	store.EnrollmentToken
	Disconnected []store.TokenHost `json:"disconnected"`
}

// deleteRevokedTokens removes the revoked tokens from the list.
func (s *Server) deleteRevokedTokens(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("status") != "revoked" {
		writeError(w, http.StatusBadRequest, errors.New("only revoked tokens can be removed: add ?status=revoked"))
		return
	}
	removed, err := store.DeleteRevokedTokens()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if removed > 0 {
		s.audit(r, "token.delete_revoked", "", fmt.Sprintf("%d revoked tokens", removed))
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": removed})
}

var errNeedsNetworkMode = errors.New("agents enroll with a DeaconGuard server on the network: run deaconguard serve --listen 0.0.0.0:8443")

// yaraRules gives an agent the advanced antivirus scan's rules, which the
// server downloads and caches, gzip-compressed.
func (h *agentHub) yaraRules(w http.ResponseWriter, r *http.Request, host store.Host) {
	input, err := yararules.Load(nil, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set(agentapi.HeaderRulesVersion, limitText(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, input.Version), 120))
	compressor := gzip.NewWriter(w)
	if _, err := compressor.Write(input.Rules); err == nil {
		compressor.Close()
	}
}

// checkAgentVersion refuses checks an agent host's agent cannot run.
func checkAgentVersion(host store.Host, selected []string) error {
	// A cluster runs only the Kubernetes check, a Mac the macOS checks, and
	// a machine every other.
	if kept := checks.ForHost(host.Kind, selected); len(kept) != len(selected) {
		if host.IsCluster() {
			return fmt.Errorf("%s is a Kubernetes cluster: it runs only the Kubernetes check", host.Address)
		}
		if host.Kind == store.KindMac {
			return fmt.Errorf("%s is a Mac: it runs the package (macOS updates) and hardening checks; the others are for Linux", host.Address)
		}
		return fmt.Errorf("the Kubernetes check runs on clusters, enrolled with the cluster agent; %s is a machine", host.Address)
	}
	if host.Transport != store.TransportAgent {
		return nil
	}
	agents, err := store.Agents()
	if err != nil {
		return err
	}
	version := agents[host.ID].Version
	for _, check := range selected {
		if !agentapi.SupportsCheck(version, check) {
			return agentapi.ErrAgentTooOld(host.Address, version, check)
		}
	}
	return nil
}
