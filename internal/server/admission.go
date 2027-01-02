package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"deaconguard/internal/admission"
	"deaconguard/internal/agentapi"
	"deaconguard/internal/checks"
	"deaconguard/internal/images"
	"deaconguard/internal/notify"
	"deaconguard/internal/scan"
	"deaconguard/internal/store"
)

// admissionShown is how many decisions a cluster's Admission tab lists.
const admissionShown = 200

// agentAdmission takes a cluster agent's admission report, POST
// /agent/v1/admission: it keeps the mode and decisions, and answers with
// the verdicts of the images the server has checked.
func (h *agentHub) agentAdmission(w http.ResponseWriter, r *http.Request, host store.Host) {
	if !host.IsCluster() {
		writeError(w, http.StatusForbidden, errors.New("only a cluster agent runs the admission webhook"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var report agentapi.AdmissionReport
	if !readJSON(w, r, &report) {
		return
	}
	if len(report.Decisions) > agentapi.MaxAdmissionDecisions || len(report.Images) > agentapi.MaxAdmissionImages {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("send at most %d decisions and %d images at a time",
			agentapi.MaxAdmissionDecisions, agentapi.MaxAdmissionImages))
		return
	}
	if report.Mode != admission.ModeBlock {
		report.Mode = admission.ModeWarn
	}
	if err := store.SaveAdmissionReport(host.ID, report.Mode, report.Decisions, time.Now()); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if h.onAdmission != nil && len(report.Decisions) > 0 {
		h.onAdmission(host, report.Decisions)
	}
	reply := agentapi.AdmissionReply{Details: link("/hosts/" + host.ID + "?view=admission")}
	if h.admissionImages != nil && len(report.Images) > 0 {
		reply.Images = h.admissionImages.verdicts(report.Images)
	}
	writeJSON(w, http.StatusOK, reply)
}

// admissionReported logs the refusals and sends them as notifications,
// one message a report.
func (s *Server) admissionReported(host store.Host, decisions []admission.Decision) {
	var denied []admission.Decision
	for _, d := range decisions {
		if d.Outcome != admission.OutcomeDenied {
			continue
		}
		denied = append(denied, d)
		test := ""
		if d.DryRun {
			test = " (a test run)"
		}
		serverLog(host.ID, store.LogWarning, "Admission on %s refused %s %s%s: %s", host.Address, d.Kind, qualifiedName(d.Namespace, d.Name), test, strings.Join(d.Reasons, "; "))
	}
	if len(denied) == 0 {
		return
	}
	title := fmt.Sprintf("%s: DeaconGuard blocked %s %s", host.Address, denied[0].Kind, qualifiedName(denied[0].Namespace, denied[0].Name))
	if len(denied) > 1 {
		title = fmt.Sprintf("%s: DeaconGuard blocked %d deploys", host.Address, len(denied))
	}
	var lines []string
	for index, d := range denied {
		if index == 5 {
			lines = append(lines, fmt.Sprintf("And %d more; see the cluster's Admission tab.", len(denied)-5))
			break
		}
		who := ""
		if d.User != "" {
			who = " by " + d.User
		}
		if d.Repeats > 0 {
			who += fmt.Sprintf(", tried %d more times before", d.Repeats)
		}
		lines = append(lines, fmt.Sprintf("%s %s%s: %s", d.Kind, qualifiedName(d.Namespace, d.Name), who, strings.Join(d.Reasons, "; ")))
	}
	s.emit(notify.Message{Event: notify.EventAdmission, Level: notify.LevelWarning, Title: title, Lines: lines,
		Link: link("/hosts/" + host.ID + "?view=admission"), HostID: host.ID, Host: host.Address,
		Data: map[string]any{"denied": len(denied)}})
}

func qualifiedName(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + "/" + name
}

// admissionResponse is GET /api/hosts/{id}/admission.
type admissionResponse struct {
	// Reported is false when the cluster's webhook has never reported: it
	// is off, or older than 1.47.0.
	Reported  bool                      `json:"reported"`
	Status    store.AdmissionStatus     `json:"status"`
	Decisions []store.AdmissionDecision `json:"decisions"`
}

func (s *Server) getAdmission(w http.ResponseWriter, r *http.Request) {
	host, err := store.GetHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if !host.IsCluster() {
		writeError(w, http.StatusBadRequest, errors.New("admission applies to clusters"))
		return
	}
	status, decisions, found, err := store.Admission(host.ID, admissionShown, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, admissionResponse{Reported: found, Status: status, Decisions: decisions})
}

// admissionImages answers what the server knows about the images webhooks
// ask about: from image scans, such as a watched repository's new pushes,
// and from the images clusters run. An image it hasn't checked is checked
// in the background, one at a time, so the next answer knows it.
type admissionImages struct {
	cluster *clusterImages
	now     func() time.Time

	mu       sync.Mutex
	scanned  map[string]admission.Verdict
	loadedAt time.Time
	queued   map[string]bool
	queue    chan string
}

// How often the image scans are read again, and how many images wait to be
// checked at most.
const (
	admissionScansRead = time.Minute
	maxAdmissionQueue  = 50
)

func newAdmissionImages(cluster *clusterImages) *admissionImages {
	a := &admissionImages{cluster: cluster, now: time.Now, queued: map[string]bool{}, queue: make(chan string, maxAdmissionQueue)}
	go a.work()
	return a
}

// normalize names an image the same way however it is written: nginx,
// docker.io/library/nginx:latest and registry-1.docker.io/library/nginx
// are one image.
func normalize(reference string) string {
	ref, err := images.ParseReference(reference)
	if err != nil {
		return strings.TrimSpace(reference)
	}
	if ref.Tag == "" && ref.Digest == "" {
		ref.Tag = "latest"
	}
	return ref.String()
}

func (a *admissionImages) scans() map[string]admission.Verdict {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanned != nil && a.now().Sub(a.loadedAt) < admissionScansRead {
		return a.scanned
	}
	scanned := map[string]admission.Verdict{}
	if list, err := store.Images(); err == nil {
		for _, image := range list {
			if image.Latest == nil || image.Latest.Status != store.ScanSucceeded {
				continue
			}
			verdict := admission.Verdict{Exploited: image.Latest.Exploited}
			scanned[normalize(image.Reference)] = verdict
			if image.Latest.Digest != "" {
				scanned["@"+image.Latest.Digest] = verdict
			}
		}
	}
	a.scanned, a.loadedAt = scanned, a.now()
	return scanned
}

// verdicts answers for the references the server has checked, and queues
// the others.
func (a *admissionImages) verdicts(references []string) map[string]admission.Verdict {
	scanned := a.scans()
	out := map[string]admission.Verdict{}
	for _, reference := range references {
		name := normalize(reference)
		if verdict, found := scanned[name]; found {
			out[reference] = verdict
			continue
		}
		if _, digest, found := strings.Cut(name, "@"); found {
			if verdict, found := scanned["@"+digest]; found {
				out[reference] = verdict
				continue
			}
		}
		if a.cluster != nil {
			if summary, failure, found := a.cached(reference); found {
				if failure == nil {
					out[reference] = admission.Verdict{Exploited: summary.Exploited, Urgent: summary.Urgent}
				}
				continue
			}
		}
		a.enqueue(reference)
	}
	return out
}

func (a *admissionImages) cached(reference string) (scan.ImageSummary, error, bool) {
	image := checks.RunningImage{Image: reference}
	if _, digest, found := strings.Cut(reference, "@"); found {
		image.Digest = digest
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		if summary, failure, found := a.cluster.Cached(image, platform); found {
			return summary, failure, true
		}
	}
	return scan.ImageSummary{}, nil, false
}

func (a *admissionImages) enqueue(reference string) {
	if a.cluster == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.queued[reference] {
		return
	}
	select {
	case a.queue <- reference:
		a.queued[reference] = true
	default:
		// Full: it is asked again with the next report.
	}
}

// work checks queued images one at a time, as cluster scans do, with the
// same cache and limits; a registry that refuses is remembered for an hour.
// It reads the linux/amd64 build, which cluster scans of arm64 clusters
// replace with the build they run.
func (a *admissionImages) work() {
	for reference := range a.queue {
		image := checks.RunningImage{Image: reference}
		if _, digest, found := strings.Cut(reference, "@"); found {
			image.Digest = digest
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		a.cluster.Check(ctx, image, "linux/amd64")
		cancel()
		a.mu.Lock()
		delete(a.queued, reference)
		a.mu.Unlock()
	}
}
