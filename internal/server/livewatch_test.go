package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"deaconguard/internal/agentapi"
	"deaconguard/internal/live"
	"deaconguard/internal/store"
)

func TestLiveWatched(t *testing.T) {
	s := newNetworkTestServer(t)
	cookie := signIn(t, s)
	hostID, bearer := enrollTestAgent(t, s, cookie, "web-01", "1.41.0")
	otherID, otherBearer := enrollTestAgent(t, s, cookie, "db-01", "1.41.0")
	add := func(body map[string]string) (*store.LiveWatch, string) {
		t.Helper()
		response := do(t, s, call{method: http.MethodPost, path: "/api/live/watched", body: body, cookie: cookie})
		if response.Code != http.StatusCreated {
			return nil, response.Body.String()
		}
		watch := decode[store.LiveWatch](t, response)
		return &watch, ""
	}
	// A watched path is a full path, without wildcards, not the whole disk
	// nor a folder whose files aren't files.
	for name, body := range map[string]map[string]string{
		"relative":     {"path": "etc/nginx"},
		"wildcard":     {"path": "/var/www/*.php"},
		"whole disk":   {"path": "/"},
		"proc":         {"path": "/proc/1"},
		"tmp":          {"path": "/tmp/"},
		"severity":     {"path": "/etc/nginx", "severity": "loud"},
		"unknown host": {"path": "/etc/nginx", "host_id": "nope"},
		"line break":   {"path": "/etc/nginx\nx"},
	} {
		if watch, _ := add(body); watch != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	viewer := signInAs(t, s, "viewer", store.RoleViewer)
	if refused := do(t, s, call{method: http.MethodPost, path: "/api/live/watched", cookie: viewer, body: map[string]string{"path": "/etc/nginx"}}); refused.Code != http.StatusForbidden {
		t.Fatalf("a viewer added a path: %d", refused.Code)
	}

	web, problem := add(map[string]string{"path": " /var/www/html/ ", "severity": "high", "host_id": hostID, "note": "the shop's PHP"})
	nginx, _ := add(map[string]string{"path": "/etc/nginx"})
	if web == nil || nginx == nil {
		t.Fatalf("add: %s", problem)
	}
	if web.Path != "/var/www/html" || web.Severity != "HIGH" || web.Scope != "web-01" || nginx.Severity != "MEDIUM" || nginx.Scope != "All hosts" || web.CreatedBy != "admin" {
		t.Fatalf("added: %+v %+v", web, nginx)
	}
	if again, problem := add(map[string]string{"path": "/etc/nginx/", "host_id": otherID}); again != nil || !strings.Contains(problem, "already watched") {
		t.Fatalf("same path twice: %s", problem)
	}

	report := func(token string, status live.Status) agentapi.LiveReply {
		t.Helper()
		response := do(t, s, call{method: http.MethodPost, path: "/agent/v1/live", body: agentapi.LiveReport{Status: status}, bearer: token,
			headers: map[string]string{agentapi.HeaderVersion: "1.41.0"}})
		if response.Code != http.StatusOK {
			t.Fatalf("report: %d %s", response.Code, response.Body.String())
		}
		return decode[agentapi.LiveReply](t, response)
	}
	// Each agent gets the paths for its machine, and says which it watches.
	reply := report(bearer, live.Status{State: live.StateActive, Since: time.Now(), Watched: 1, CheckOnly: []string{"/var/www/html"}})
	if len(reply.Watch) != 2 || reply.Watch[0].Path != "/var/www/html" || reply.Watch[0].Severity != "HIGH" {
		t.Fatalf("web-01 paths: %+v", reply.Watch)
	}
	if reply := report(otherBearer, live.Status{State: live.StateActive, Since: time.Now()}); len(reply.Watch) != 1 || reply.Watch[0].ID != nginx.ID {
		t.Fatalf("db-01 paths: %+v", reply.Watch)
	}
	mine := decode[liveResponse](t, do(t, s, call{method: http.MethodGet, path: "/api/hosts/" + hostID + "/live", cookie: cookie}))
	if len(mine.Watched) != 2 || mine.Status.Watched != 1 || strings.Join(mine.Status.CheckOnly, ",") != "/var/www/html" {
		t.Fatalf("web-01: %+v %+v", mine.Watched, mine.Status)
	}
	list := decode[[]store.LiveWatch](t, do(t, s, call{method: http.MethodGet, path: "/api/live/watched", cookie: viewer}))
	if len(list) != 2 || list[0].Path != "/etc/nginx" || list[1].Note != "the shop's PHP" {
		t.Fatalf("list: %+v", list)
	}

	changed := do(t, s, call{method: http.MethodPut, path: fmt.Sprintf("/api/live/watched/%d", nginx.ID), cookie: cookie,
		body: map[string]string{"path": "/etc/nginx/sites-enabled", "severity": "critical", "host_id": otherID}})
	if saved := decode[store.LiveWatch](t, changed); changed.Code != http.StatusOK || saved.Severity != "CRITICAL" || saved.Scope != "db-01" {
		t.Fatalf("changed: %d %s", changed.Code, changed.Body.String())
	}
	if reply := report(bearer, live.Status{State: live.StateActive, Since: time.Now()}); len(reply.Watch) != 1 {
		t.Fatalf("web-01 paths after the change: %+v", reply.Watch)
	}
	if removed := do(t, s, call{method: http.MethodDelete, path: fmt.Sprintf("/api/live/watched/%d", web.ID), cookie: cookie}); removed.Code != http.StatusNoContent {
		t.Fatalf("removed: %d", removed.Code)
	}
	if again := do(t, s, call{method: http.MethodDelete, path: fmt.Sprintf("/api/live/watched/%d", web.ID), cookie: cookie}); again.Code != http.StatusNotFound {
		t.Fatalf("removed twice: %d", again.Code)
	}
	if reply := report(bearer, live.Status{State: live.StateActive, Since: time.Now()}); len(reply.Watch) != 0 {
		t.Fatalf("web-01 paths after removing: %+v", reply.Watch)
	}

	// A machine gets at most MaxLiveWatchesPerHost paths.
	for i := range store.MaxLiveWatchesPerHost - 1 {
		if watch, problem := add(map[string]string{"path": fmt.Sprintf("/srv/app%d", i), "host_id": otherID}); watch == nil {
			t.Fatalf("path %d: %s", i, problem)
		}
	}
	if watch, problem := add(map[string]string{"path": "/srv/one-too-many", "host_id": otherID}); watch != nil || !strings.Contains(problem, "at most 32") {
		t.Fatalf("over the limit: %s", problem)
	}

	entries, err := store.AuditLog(100)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{}
	for _, entry := range entries {
		actions[entry.Action] += entry.Detail + "\n"
	}
	if !strings.Contains(actions["live.watch_add"], "/etc/nginx (medium); on all hosts") || !strings.Contains(actions["live.watch_change"], "→ /etc/nginx/sites-enabled (critical); on db-01") ||
		!strings.Contains(actions["live.watch_remove"], "/var/www/html (high); on web-01") {
		t.Fatalf("audit: %v", actions)
	}
}
