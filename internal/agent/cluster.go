package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"deaconguard/internal/admission"
	"deaconguard/internal/agentapi"
	"deaconguard/internal/checks"
	"deaconguard/internal/kube"
	"deaconguard/internal/scan"
)

// connectCluster reaches the API of the cluster the agent runs in; tests
// replace it.
var connectCluster = func() (*kube.Client, error) { return kube.Connect("", "") }

// scanCluster runs a cluster agent's job: the Kubernetes check, read-only,
// with the pod's service account. The server adds the version's support
// and CVEs, so the agent needs to reach only the API and the server.
func scanCluster(ctx context.Context, config Config, job agentapi.Job, emit func(scan.Event)) (map[string]any, error) {
	for _, id := range job.Checks {
		if id != checks.Kubernetes {
			return nil, fmt.Errorf("a cluster agent runs only the Kubernetes check, not %q", id)
		}
	}
	client, err := connectCluster()
	if err != nil {
		return nil, fmt.Errorf("reach the Kubernetes API: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	return scan.RunCluster(ctx, client, config.Cluster, config.HostID, emit)
}

// serveAdmission runs the admission webhook when
// $DEACONGUARD_ADMISSION_LISTEN names an address, such as :8443, with the
// certificate and key in $DEACONGUARD_ADMISSION_CERT and _KEY, which the
// Helm chart makes. $DEACONGUARD_ADMISSION_MODE is warn (the default) or
// block (1.47.0 and later); _SEVERITY is the least severity that warns,
// _BLOCK_SEVERITY the least that refuses, and _BLOCK_EXPLOITED=false lets
// images with exploited vulnerabilities through with a warning. It reports
// its decisions to the server and learns the images' verdicts from it. It
// stops with ctx.
func serveAdmission(ctx context.Context, current *atomic.Pointer[serverClient], log *agentLog) {
	address := os.Getenv("DEACONGUARD_ADMISSION_LISTEN")
	if address == "" {
		return
	}
	pair, err := tls.LoadX509KeyPair(os.Getenv("DEACONGUARD_ADMISSION_CERT"), os.Getenv("DEACONGUARD_ADMISSION_KEY"))
	if err != nil {
		log.warn("The admission webhook can't start: %v", err)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("DEACONGUARD_ADMISSION_MODE")))
	if mode != admission.ModeBlock {
		mode = admission.ModeWarn
	}
	state := newAdmissionState(time.Now)
	config := admission.Config{
		Mode: mode, WarnSeverity: os.Getenv("DEACONGUARD_ADMISSION_SEVERITY"), BlockSeverity: os.Getenv("DEACONGUARD_ADMISSION_BLOCK_SEVERITY"),
		BlockExploited: !slices.Contains([]string{"false", "off", "no", "0"}, strings.ToLower(strings.TrimSpace(os.Getenv("DEACONGUARD_ADMISSION_BLOCK_EXPLOITED")))),
		Images:         state, Record: state.record,
		Logf: func(format string, arguments ...any) { log.info(format, arguments...) },
	}
	var handler atomic.Pointer[http.Handler]
	build := func(details string) {
		c := config
		c.Details = details
		h := admission.New(c)
		handler.Store(&h)
	}
	build("")
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		reportAdmission(ctx, current, state, mode, build, log)
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /validate", func(w http.ResponseWriter, r *http.Request) { (*handler.Load()).ServeHTTP(w, r) })
	server := &http.Server{
		Addr: address, Handler: mux,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	log.info("Admission webhook (%s mode) on %s", mode, address)
	if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.warn("The admission webhook stopped: %v", err)
	}
	if ctx.Err() != nil {
		// Let the last decisions reach the server before the agent exits.
		select {
		case <-reported:
		case <-time.After(7 * time.Second):
		}
	}
}

// How long the webhook trusts a verdict, how long it keeps using one the
// server couldn't refresh, and how long the same decision is counted
// rather than reported again.
const (
	verdictFresh   = time.Hour
	verdictKept    = 24 * time.Hour
	decisionRepeat = time.Hour
	maxVerdicts    = 5000
	maxPending     = 500
)

type verdictEntry struct {
	verdict admission.Verdict
	at      time.Time
}

type repeatEntry struct {
	at    time.Time
	count int
}

// admissionState is what the webhook knows between reports: the images'
// verdicts, the references to ask about, and the decisions to send.
type admissionState struct {
	now      func() time.Time
	mu       sync.Mutex
	verdicts map[string]verdictEntry
	ask      map[string]bool
	pending  []admission.Decision
	repeats  map[string]repeatEntry
	denied   chan struct{}
}

func newAdmissionState(now func() time.Time) *admissionState {
	return &admissionState{now: now, verdicts: map[string]verdictEntry{}, ask: map[string]bool{}, repeats: map[string]repeatEntry{},
		denied: make(chan struct{}, 1)}
}

// Lookup answers from the verdicts held, and asks the server about the
// references it has none for, or a stale one.
func (s *admissionState) Lookup(reference string) (admission.Verdict, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, found := s.verdicts[reference]
	age := s.now().Sub(entry.at)
	if !found || age >= verdictFresh {
		if len(s.ask) < agentapi.MaxAdmissionImages*5 {
			s.ask[reference] = true
		}
	}
	if !found || age >= verdictKept {
		return admission.Verdict{}, false
	}
	return entry.verdict, true
}

// record keeps a decision to send, or counts it when the same one was sent
// within decisionRepeat: Flux and Argo CD retry a refused apply every few
// minutes.
func (s *admissionState) record(decision admission.Decision) {
	key := strings.Join([]string{decision.Outcome, fmt.Sprint(decision.DryRun), decision.Kind, decision.Namespace, decision.Name, strings.Join(decision.Reasons, "\n")}, "\x00")
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if previous, found := s.repeats[key]; found && now.Sub(previous.at) < decisionRepeat {
		previous.count++
		s.repeats[key] = previous
		return
	}
	decision.Repeats = s.repeats[key].count
	s.repeats[key] = repeatEntry{at: now}
	if len(s.repeats) > maxPending*4 {
		for k, entry := range s.repeats {
			if now.Sub(entry.at) >= decisionRepeat {
				delete(s.repeats, k)
			}
		}
	}
	if len(s.pending) >= maxPending {
		s.pending = s.pending[1:]
	}
	s.pending = append(s.pending, decision)
	if decision.Outcome == admission.OutcomeDenied {
		select {
		case s.denied <- struct{}{}:
		default:
		}
	}
}

// take returns what to report: at most a batch of decisions, and of the
// references to ask about.
func (s *admissionState) take() ([]admission.Decision, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	decisions := s.pending[:min(len(s.pending), agentapi.MaxAdmissionDecisions)]
	s.pending = s.pending[len(decisions):]
	var images []string
	for reference := range s.ask {
		if len(images) == agentapi.MaxAdmissionImages {
			break
		}
		images = append(images, reference)
		delete(s.ask, reference)
	}
	return decisions, images
}

// giveBack keeps a report that couldn't be sent, to send again.
func (s *admissionState) giveBack(decisions []admission.Decision, images []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = append(decisions, s.pending...)
	if len(s.pending) > maxPending {
		s.pending = s.pending[len(s.pending)-maxPending:]
	}
	for _, reference := range images {
		s.ask[reference] = true
	}
}

// learn keeps the server's verdicts; an image it left out is asked again.
func (s *admissionState) learn(asked []string, verdicts map[string]admission.Verdict) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, reference := range asked {
		verdict, found := verdicts[reference]
		if !found {
			continue
		}
		s.verdicts[reference] = verdictEntry{verdict: verdict, at: now}
	}
	if len(s.verdicts) > maxVerdicts {
		for reference, entry := range s.verdicts {
			if now.Sub(entry.at) >= verdictFresh {
				delete(s.verdicts, reference)
			}
		}
	}
}

// reportAdmission sends the webhook's decisions and questions to the
// server every agentapi.AdmissionInterval, and a few seconds after a
// refusal, so the dashboard and notifications show it soon.
func reportAdmission(ctx context.Context, current *atomic.Pointer[serverClient], state *admissionState, mode string, build func(string), log *agentLog) {
	ticker := time.NewTicker(agentapi.AdmissionInterval)
	defer ticker.Stop()
	details := ""
	// When the agent stops, as on an upgrade, the decisions not sent yet
	// are sent once more, so a refusal just before isn't lost.
	defer func() {
		c := current.Load()
		decisions, _ := state.take()
		if c == nil || len(decisions) == 0 {
			return
		}
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var reply agentapi.AdmissionReply
		_ = c.call(flush, http.MethodPost, agentapi.PathAdmission, agentapi.AdmissionReport{Mode: mode, Decisions: decisions}, &reply, 5*time.Second)
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-state.denied:
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		c := current.Load()
		if c == nil {
			continue
		}
		decisions, images := state.take()
		var reply agentapi.AdmissionReply
		err := c.call(ctx, http.MethodPost, agentapi.PathAdmission, agentapi.AdmissionReport{Mode: mode, Decisions: decisions, Images: images}, &reply, 30*time.Second)
		if err != nil {
			// A server older than 1.47.0 has nowhere to send them: the
			// webhook goes on answering from the manifests alone.
			if errors.Is(err, errRejected) && strings.Contains(err.Error(), "HTTP 404") {
				log.warn("The server is older than 1.47.0: admission decisions aren't kept and images aren't checked; upgrade the server")
				return
			}
			state.giveBack(decisions, images)
			continue
		}
		state.learn(images, reply.Images)
		if reply.Details != details {
			details = reply.Details
			build(details)
		}
	}
}
