package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"deaconguard/internal/agentapi"
	"deaconguard/internal/live"
	"deaconguard/internal/store"
)

func TestLiveAlertSteps(t *testing.T) {
	s := newNetworkTestServer(t)
	cookie := signIn(t, s)
	// The steps come from the server, so an older agent's alerts have them too.
	hostID, bearer := enrollTestAgent(t, s, cookie, "web-01", "1.33.0")
	report := agentapi.LiveReport{Status: live.Status{State: live.StateActive}, Alerts: []live.Alert{
		{Rule: live.RuleReverseShell, Severity: "CRITICAL", Title: "shell", PID: 4960, Program: "/usr/bin/bash", Remote: "8.8.4.4:4444"},
		{Rule: live.RuleTempProgram, Severity: "LOW", Title: "test", PID: 5, Test: true},
	}}
	if response := do(t, s, call{method: http.MethodPost, path: "/agent/v1/live", body: report, bearer: bearer,
		headers: map[string]string{agentapi.HeaderVersion: "1.33.0"}}); response.Code != http.StatusOK {
		t.Fatalf("report: %d %s", response.Code, response.Body.String())
	}
	alerts, err := store.LiveAlerts(hostID, 10)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("alerts: %v %v", alerts, err)
	}
	// Seeing what to do takes no more than seeing the alert.
	viewer := signInAs(t, s, "viewer", store.RoleViewer)
	for _, alert := range alerts {
		response := do(t, s, call{method: http.MethodGet, path: fmt.Sprintf("/api/live/alerts/%d/steps", alert.ID), cookie: viewer})
		if response.Code != http.StatusOK {
			t.Fatalf("steps: %d %s", response.Code, response.Body.String())
		}
		found := decode[liveStepsResponse](t, response)
		if alert.Test {
			if len(found.Steps) != 0 || !strings.Contains(response.Body.String(), `"steps":[]`) {
				t.Errorf("a test alert: %s", response.Body.String())
			}
			continue
		}
		if found.Host != "web-01" || len(found.Steps) < 4 || found.Steps[1].Command != "sudo kill -9 4960" || !found.Steps[1].Changes || found.Steps[0].Changes {
			t.Errorf("steps: %+v", found)
		}
	}
	for path, want := range map[string]int{"/api/live/alerts/99999/steps": http.StatusNotFound, "/api/live/alerts/x/steps": http.StatusBadRequest} {
		if response := do(t, s, call{method: http.MethodGet, path: path, cookie: cookie}); response.Code != want {
			t.Errorf("%s: %d", path, response.Code)
		}
	}
	if response := do(t, s, call{method: http.MethodGet, path: fmt.Sprintf("/api/live/alerts/%d/steps", alerts[0].ID)}); response.Code != http.StatusUnauthorized {
		t.Errorf("signed out: %d", response.Code)
	}
}
