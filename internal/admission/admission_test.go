package admission

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reviewOf(object map[string]any) []byte {
	raw, _ := json.Marshal(object)
	body, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"uid": "abc-123", "namespace": "shop", "kind": map[string]any{"group": "apps", "version": "v1", "kind": object["kind"]}, "object": json.RawMessage(raw),
	}})
	return body
}

func deployment(annotations map[string]any) map[string]any {
	return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "annotations": annotations},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"hostPID": true, "containers": []any{
			map[string]any{"name": "web", "image": "nginx", "securityContext": map[string]any{"privileged": true}}}}}}}
}

func answer(t *testing.T, handler http.Handler, body []byte) (bool, string, []string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body)))
	var out struct {
		Response struct {
			UID      string   `json:"uid"`
			Allowed  bool     `json:"allowed"`
			Warnings []string `json:"warnings"`
		} `json:"response"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer: %d %s", recorder.Code, recorder.Body.String())
	}
	return out.Response.Allowed, out.Response.UID, out.Response.Warnings
}

func TestWarnsButNeverBlocks(t *testing.T) {
	handler := Handler("high", nil)
	allowed, uid, warnings := answer(t, handler, reviewOf(deployment(nil)))
	if !allowed || uid != "abc-123" || len(warnings) != 2 {
		t.Fatalf("allowed %v, uid %s, warnings %v", allowed, uid, warnings)
	}
	if warnings[0] != "DeaconGuard DG-K8S-001 critical: Deployment shop/web: container web is privileged" || !strings.Contains(warnings[1], "hostPID") {
		t.Fatalf("warnings: %v", warnings)
	}
	// Medium adds the unpinned image and running as root.
	if _, _, medium := answer(t, Handler("medium", nil), reviewOf(deployment(nil))); len(medium) <= len(warnings) {
		t.Fatalf("medium: %v", medium)
	}
	// The ignore annotation is honoured.
	if _, _, none := answer(t, handler, reviewOf(deployment(map[string]any{"deaconguard.io/ignore": "DG-K8S-001, DG-K8S-002"}))); len(none) != 0 {
		t.Fatalf("ignored: %v", none)
	}
	// A controller's pod was checked through the controller.
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "web-1", "ownerReferences": []any{map[string]any{"kind": "ReplicaSet"}}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx", "securityContext": map[string]any{"privileged": true}}}}}
	if allowed, _, owned := answer(t, handler, reviewOf(pod)); !allowed || len(owned) != 0 {
		t.Fatalf("an owned pod: %v %v", allowed, owned)
	}
	// Not a review: refused, not crashed.
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader("{}")))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("not a review: %d", recorder.Code)
	}
}

type knownImages map[string]Verdict

func (k knownImages) Lookup(reference string) (Verdict, bool) {
	verdict, found := k[reference]
	return verdict, found
}

type answered struct {
	Allowed  bool
	Warnings []string
	Message  string
	Code     int
}

func answerFull(t *testing.T, handler http.Handler, body []byte) answered {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body)))
	var out struct {
		Response struct {
			Allowed  bool     `json:"allowed"`
			Warnings []string `json:"warnings"`
			Status   struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		} `json:"response"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer: %d %s", recorder.Code, recorder.Body.String())
	}
	return answered{out.Response.Allowed, out.Response.Warnings, out.Response.Status.Message, out.Response.Status.Code}
}

func TestBlockModeRefusesAndRecords(t *testing.T) {
	var decisions []Decision
	images := knownImages{"nginx": {Exploited: 2, Urgent: []string{"CVE-2026-1", "CVE-2026-2"}}}
	handler := New(Config{Mode: ModeBlock, WarnSeverity: "high", BlockSeverity: "critical", BlockExploited: true, Images: images,
		Record: func(d Decision) { decisions = append(decisions, d) }, Details: "https://dg.example.com/hosts/c1?tab=admission"})
	out := answerFull(t, handler, reviewOf(deployment(nil)))
	if out.Allowed || out.Code != http.StatusForbidden {
		t.Fatalf("a privileged deployment with an exploited image was allowed: %+v", out)
	}
	for _, want := range []string{"DeaconGuard blocked Deployment shop/web:", "DG-K8S-001 critical", "image nginx has 2 vulnerabilities known to be exploited; most urgent to fix: CVE-2026-1, CVE-2026-2",
		"Your cluster's admins set DeaconGuard to block these", "https://dg.example.com/hosts/c1?tab=admission"} {
		if !strings.Contains(out.Message, want) {
			t.Fatalf("the refusal lacks %q:\n%s", want, out.Message)
		}
	}
	// hostPID is high: below the block severity, so it only warns.
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "hostPID") {
		t.Fatalf("warnings: %v", out.Warnings)
	}
	if len(decisions) != 1 || decisions[0].Outcome != OutcomeDenied || decisions[0].Mode != ModeBlock || decisions[0].Name != "web" ||
		decisions[0].Namespace != "shop" || len(decisions[0].Images) != 1 || len(decisions[0].Reasons) != 2 {
		t.Fatalf("decisions: %+v", decisions)
	}
	// Exploited images only warn when they aren't set to block.
	handler = New(Config{Mode: ModeBlock, WarnSeverity: "high", BlockSeverity: "critical", Images: images})
	ignored := deployment(map[string]any{"deaconguard.io/ignore": "DG-K8S-001"})
	if out := answerFull(t, handler, reviewOf(ignored)); !out.Allowed || len(out.Warnings) != 2 || !strings.Contains(out.Warnings[1], "known to be exploited") {
		t.Fatalf("not blocking images: %+v", out)
	}
	// Warn mode never refuses, whatever it finds.
	handler = New(Config{Mode: ModeWarn, WarnSeverity: "high", BlockSeverity: "low", BlockExploited: true, Images: images})
	if out := answerFull(t, handler, reviewOf(deployment(nil))); !out.Allowed || out.Message != "" || len(out.Warnings) != 3 {
		t.Fatalf("warn mode: %+v", out)
	}
	// An image the server hasn't checked is allowed.
	handler = New(Config{Mode: ModeBlock, BlockSeverity: "critical", BlockExploited: true, Images: knownImages{}})
	if out := answerFull(t, handler, reviewOf(deployment(map[string]any{"deaconguard.io/ignore": "DG-K8S-001"}))); !out.Allowed {
		t.Fatalf("an unknown image was refused: %+v", out)
	}
}

func TestImagesOfWorkloads(t *testing.T) {
	cron := map[string]any{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"name": "nightly"},
		"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"initContainers": []any{map[string]any{"name": "init", "image": "busybox:1.37"}},
			"containers":     []any{map[string]any{"name": "a", "image": "app:2"}, map[string]any{"name": "b", "image": "app:2"}}}}}}}}
	raw, _ := json.Marshal(cron)
	object := Inspect(raw, "jobs")
	if object.Kind != "CronJob" || object.Namespace != "jobs" || object.Name != "nightly" || strings.Join(object.Images, ",") != "busybox:1.37,app:2" {
		t.Fatalf("%+v", object)
	}
}

func TestDryRunIsMarked(t *testing.T) {
	var decisions []Decision
	handler := New(Config{Mode: ModeBlock, BlockSeverity: "critical", Record: func(d Decision) { decisions = append(decisions, d) }})
	raw, _ := json.Marshal(deployment(nil))
	body, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"uid": "u", "namespace": "shop", "operation": "UPDATE", "dryRun": true, "userInfo": map[string]any{"username": "system:serviceaccount:flux-system:kustomize-controller"},
		"kind": map[string]any{"group": "apps", "version": "v1", "kind": "Deployment"}, "object": json.RawMessage(raw)}})
	if out := answerFull(t, handler, body); out.Allowed {
		t.Fatalf("a dry run of a refused object must be refused too: %+v", out)
	}
	if len(decisions) != 1 || !decisions[0].DryRun || decisions[0].Operation != "UPDATE" || !strings.Contains(decisions[0].User, "kustomize-controller") {
		t.Fatalf("%+v", decisions)
	}
}
