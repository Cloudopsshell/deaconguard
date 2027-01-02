package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"deaconguard/internal/admission"
	"deaconguard/internal/agentapi"
	"deaconguard/internal/store"
)

func TestAdmissionReports(t *testing.T) {
	s := newNetworkTestServer(t)
	cookie := signIn(t, s)
	clusterID, bearer := enrollTestCluster(t, s, cookie, "prod")
	_, machineBearer := enrollTestAgent(t, s, cookie, "web-01", "1.47.0")

	get := func() admissionResponse {
		t.Helper()
		response := do(t, s, call{method: http.MethodGet, path: "/api/hosts/" + clusterID + "/admission", cookie: cookie})
		if response.Code != http.StatusOK {
			t.Fatalf("admission: %d %s", response.Code, response.Body.String())
		}
		return decode[admissionResponse](t, response)
	}
	if first := get(); first.Reported || len(first.Decisions) != 0 {
		t.Fatalf("before any report: %+v", first)
	}

	// A watched repository's scan knows nginx:1.25; the other image isn't known.
	image, err := store.AddImage("nginx:1.25", "linux/amd64", false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	queued, _ := store.QueueImageScan(image.ID, "admin")
	queued.Status, queued.Exploited, queued.Digest = store.ScanSucceeded, 3, "sha256:"+strings.Repeat("a", 64)
	if err := store.FinishImageScan(queued, ""); err != nil {
		t.Fatal(err)
	}

	var notified []string
	s.agents.onAdmission = func(host store.Host, decisions []admission.Decision) {
		s.admissionReported(host, decisions)
		for _, d := range decisions {
			notified = append(notified, d.Outcome)
		}
	}
	report := func(bearer string, body agentapi.AdmissionReport) (int, agentapi.AdmissionReply) {
		t.Helper()
		response := do(t, s, call{method: http.MethodPost, path: "/agent/v1/admission", body: body, bearer: bearer, headers: map[string]string{agentapi.HeaderVersion: "1.47.0"}})
		if response.Code != http.StatusOK {
			return response.Code, agentapi.AdmissionReply{}
		}
		return response.Code, decode[agentapi.AdmissionReply](t, response)
	}
	if code, _ := report(machineBearer, agentapi.AdmissionReport{Mode: "block"}); code != http.StatusForbidden {
		t.Fatalf("a machine agent reported admission: %d", code)
	}
	code, reply := report(bearer, agentapi.AdmissionReport{Mode: "block",
		Images: []string{"docker.io/library/nginx:1.25", "shop:2"},
		Decisions: []admission.Decision{
			{At: time.Now(), Mode: "block", Outcome: "denied", Kind: "Deployment", Namespace: "shop", Name: "web", User: "alex", Reasons: []string{"DG-K8S-001 critical: privileged"}},
			{At: time.Now(), Mode: "block", Outcome: "warned", Kind: "Deployment", Namespace: "shop", Name: "api", Reasons: []string{"DG-K8S-010 medium: no limits"}},
		}})
	if code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	// nginx:1.25 is the same image however it's written; shop:2 isn't known.
	if verdict, found := reply.Images["docker.io/library/nginx:1.25"]; !found || verdict.Exploited != 3 {
		t.Fatalf("verdicts: %+v", reply.Images)
	}
	if _, found := reply.Images["shop:2"]; found {
		t.Fatalf("an image nobody checked has a verdict: %+v", reply.Images)
	}
	if strings.Join(notified, ",") != "denied,warned" {
		t.Fatalf("notified: %v", notified)
	}
	got := get()
	if !got.Reported || got.Status.Mode != "block" || got.Status.Denied24h != 1 || got.Status.Warned24h != 1 || len(got.Decisions) != 2 ||
		got.Decisions[1].User != "alex" {
		t.Fatalf("after a report: %+v", got)
	}
	// Too many at once is refused.
	many := agentapi.AdmissionReport{Mode: "warn", Images: make([]string, agentapi.MaxAdmissionImages+1)}
	if code, _ := report(bearer, many); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many images: %d", code)
	}
	// Only clusters have an Admission tab.
	machine := do(t, s, call{method: http.MethodGet, path: "/api/hosts/" + hostIDFor(t, "web-01") + "/admission", cookie: cookie})
	if machine.Code != http.StatusBadRequest {
		t.Fatalf("a machine's admission: %d", machine.Code)
	}
}

func hostIDFor(t *testing.T, address string) string {
	t.Helper()
	hosts, err := store.ListHosts()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.Address == address || h.Hostname == address {
			return h.ID
		}
	}
	t.Fatalf("no host %s", address)
	return ""
}
