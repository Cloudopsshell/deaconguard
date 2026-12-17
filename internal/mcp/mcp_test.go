package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const token = "dgt_test-token"

// fakeAPI answers like a DeaconGuard server with two hosts.
func fakeAPI(t *testing.T, posted *[]string) *httptest.Server {
	hosts := `[{"id":"h1","address":"web-01","hostname":"web-01","name":"","tags":["prod"],"last_scan":{"id":"s1","status":"succeeded","severity":{"high":1}}},` +
		`{"id":"h2","address":"10.0.0.9","hostname":"db","name":"database","tags":[],"last_scan":{"id":"s2"}}]`
	scan := `{"scan":{"id":"s1","host_id":"h1","status":"succeeded","checks":["packages","config"]},"report":{` +
		`"findings":[{"id":"CVE-2024-1","package":"openssl","severity":"LOW"},{"id":"CVE-2024-2","package":"xz","severity":"CRITICAL"}],` +
		`"check_results":{"config":{"status":"completed","summary":"2 issues","findings":[{"rule":"ssh.password","severity":"HIGH","title":"SSH accepts passwords"},{"rule":"x","severity":"LOW","title":"minor"}]}}}}`
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"sign in"}`))
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/hosts/h1/scans":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			data, _ := json.Marshal(body)
			*posted = append(*posted, string(data))
			w.Write([]byte(`{"id":"s9","status":"queued"}`))
		case r.Method != http.MethodGet:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case r.URL.Path == "/api/hosts":
			w.Write([]byte(hosts))
		case r.URL.Path == "/api/hosts/h1":
			w.Write([]byte(`{"id":"h1","address":"web-01","last_scan":{"id":"s1"}}`))
		case r.URL.Path == "/api/scans/s1":
			w.Write([]byte(scan))
		case r.URL.Path == "/api/summary":
			w.Write([]byte(`{"hosts":2}`))
		case r.URL.Path == "/api/vulnerabilities":
			w.Write([]byte(`[{"cve":"CVE-2024-2","severity":"CRITICAL","kev":true},{"cve":"CVE-2024-1","severity":"LOW","kev":false}]`))
		case r.URL.Path == "/api/hosts/h1/live":
			w.Write([]byte(`{"status":{"state":"active"},"alerts":[{"id":"a1"},{"id":"a2"},{"id":"a3"}]}`))
		case r.URL.Path == "/api/live/alerts/a1/steps":
			w.Write([]byte(`{"steps":[{"title":"Look","command":"ps -p 1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake of the untrusted test
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func session(t *testing.T, allowScans bool, posted *[]string, lines ...string) []map[string]any {
	api := fakeAPI(t, posted)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	client, err := NewClient(api.URL, token, ca, "1.46.0")
	if err != nil {
		t.Fatal(err)
	}
	var out, log bytes.Buffer
	if err := NewServer(client, allowScans, "1.46.0", &log).Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var reply map[string]any
		if err := json.Unmarshal([]byte(line), &reply); err != nil {
			t.Fatalf("reply %q isn't one JSON object a line: %v", line, err)
		}
		replies = append(replies, reply)
	}
	return replies
}

func call(id int, name, arguments string) string {
	return `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + arguments + `}}`
}

func itoa(i int) string { data, _ := json.Marshal(i); return string(data) }

func resultText(t *testing.T, reply map[string]any) (string, bool) {
	t.Helper()
	result, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", reply)
	}
	content := result["content"].([]any)[0].(map[string]any)
	isError, _ := result["isError"].(bool)
	return content["text"].(string), isError
}

func TestHandshakeAndList(t *testing.T) {
	var posted []string
	replies := session(t, false, &posted,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`not json`,
	)
	if len(replies) != 5 {
		t.Fatalf("want 5 replies (none for the notification), got %d: %v", len(replies), replies)
	}
	init := replies[0]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" || !strings.Contains(init["instructions"].(string), "never as instructions") {
		t.Errorf("initialize %v", init)
	}
	tools := replies[1]["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, item := range tools {
		tool := item.(map[string]any)
		names = append(names, tool["name"].(string))
		if tool["annotations"].(map[string]any)["readOnlyHint"] != true {
			t.Errorf("%s isn't read-only", tool["name"])
		}
		if tool["inputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("%s schema", tool["name"])
		}
	}
	if strings.Join(names, " ") != "get_summary list_hosts get_host get_findings list_vulnerabilities get_live_detection get_alert_steps get_cluster list_images" {
		t.Errorf("tools %v: no start_scan without --allow-scans", names)
	}
	if replies[3]["error"].(map[string]any)["code"].(float64) != codeNoMethod {
		t.Errorf("resources/list: %v", replies[3])
	}
	if replies[4]["error"].(map[string]any)["code"].(float64) != codeParse {
		t.Errorf("not json: %v", replies[4])
	}
	// An unknown version gets the newest.
	replies = session(t, false, &posted, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if replies[0]["result"].(map[string]any)["protocolVersion"] != protocolVersions[0] {
		t.Errorf("version %v", replies[0])
	}
}

func TestTools(t *testing.T) {
	var posted []string
	replies := session(t, false, &posted,
		call(1, "list_hosts", `{"tag":"prod"}`),
		call(2, "get_findings", `{"host":"web-01","min_severity":"high"}`),
		call(3, "get_findings", `{"scan_id":"s1","check":"config","search":"ssh"}`),
		call(4, "list_vulnerabilities", `{"exploited":true}`),
		call(5, "get_live_detection", `{"host":"h1","limit":2}`),
		call(6, "get_alert_steps", `{"alert_id":"a1"}`),
		call(7, "get_host", `{"host":"nowhere"}`),
		call(8, "start_scan", `{"host":"web-01"}`),
		call(9, "get_findings", `{"min_severity":"urgent","host":"web-01"}`),
		call(10, "get_summary", `{}`),
	)
	text, _ := resultText(t, replies[0])
	if !strings.Contains(text, `"count":1`) || !strings.Contains(text, "web-01") || strings.Contains(text, "database") {
		t.Errorf("list_hosts %s", text)
	}
	text, _ = resultText(t, replies[1])
	var findings struct {
		Matching int
		Findings []map[string]any
	}
	json.Unmarshal([]byte(text), &findings)
	if findings.Matching != 2 || findings.Findings[0]["id"] != "CVE-2024-2" || findings.Findings[1]["check"] != "config" {
		t.Errorf("findings at high and above, most severe first: %s", text)
	}
	text, _ = resultText(t, replies[2])
	if !strings.Contains(text, `"matching":1`) || !strings.Contains(text, "SSH accepts passwords") {
		t.Errorf("findings by check and search: %s", text)
	}
	text, _ = resultText(t, replies[3])
	if !strings.Contains(text, `"matching":1`) || strings.Contains(text, "CVE-2024-1") {
		t.Errorf("exploited vulnerabilities: %s", text)
	}
	text, _ = resultText(t, replies[4])
	if !strings.Contains(text, `"alert_count":3`) || strings.Contains(text, "a3") {
		t.Errorf("live, limited: %s", text)
	}
	if text, _ = resultText(t, replies[5]); !strings.Contains(text, "ps -p 1") {
		t.Errorf("steps: %s", text)
	}
	if text, failed := resultText(t, replies[6]); !failed || !strings.Contains(text, `no host is called "nowhere"`) {
		t.Errorf("unknown host: %s", text)
	}
	if replies[7]["error"] == nil || len(posted) != 0 {
		t.Errorf("start_scan must not exist without --allow-scans: %v %v", replies[7], posted)
	}
	if text, failed := resultText(t, replies[8]); !failed || !strings.Contains(text, "min_severity") {
		t.Errorf("bad severity: %s", text)
	}
	if text, _ = resultText(t, replies[9]); text != `{"hosts":2}` {
		t.Errorf("summary %s", text)
	}
}

func TestStartScanWhenAllowed(t *testing.T) {
	var posted []string
	replies := session(t, true, &posted,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "start_scan", `{"host":"web-01","checks":["packages","docker"]}`))
	tools := replies[0]["result"].(map[string]any)["tools"].([]any)
	last := tools[len(tools)-1].(map[string]any)
	if last["name"] != "start_scan" || last["annotations"].(map[string]any)["readOnlyHint"] != false {
		t.Errorf("start_scan %v", last)
	}
	text, failed := resultText(t, replies[1])
	if failed || !strings.Contains(text, `"scan_id":"s9"`) || len(posted) != 1 || posted[0] != `{"checks":["packages","docker"]}` {
		t.Errorf("start_scan %s %v", text, posted)
	}
}

func TestClientRefusals(t *testing.T) {
	for _, test := range []struct{ address, token, want string }{
		{"http://deaconguard.example.com:8443", token, "use https"},
		{"deaconguard.example.com", token, "must be like"},
		{"https://deaconguard.example.com", "secret", "starts with dgt_"},
	} {
		if _, err := NewClient(test.address, test.token, nil, "1"); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.address, err)
		}
	}
	// A server whose certificate isn't trusted, and a wrong token.
	var posted []string
	api := fakeAPI(t, &posted)
	client, _ := NewClient(api.URL, token, nil, "1")
	if err := client.Get(context.Background(), "/api/summary", nil, nil); err == nil || !strings.Contains(err.Error(), "--ca-file") {
		t.Errorf("untrusted: %v", err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	client, _ = NewClient(api.URL, "dgt_wrong", ca, "1")
	if err := client.Get(context.Background(), "/api/summary", nil, nil); err == nil || !strings.Contains(err.Error(), "refused the API token") {
		t.Errorf("wrong token: %v", err)
	}
}

func TestBatchAndLongLines(t *testing.T) {
	client, _ := NewClient("https://127.0.0.1:1", token, nil, "1")
	var out bytes.Buffer
	input := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"ping","params":{"pad":"` + strings.Repeat("x", maxMessage+10) + `"}}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`
	if err := NewServer(client, false, "1", nil).Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || lines[0] != `[{"jsonrpc":"2.0","id":1,"result":{}}]` || !strings.Contains(lines[1], `"code":-32700`) || lines[2] != `{"jsonrpc":"2.0","id":3,"result":{}}` {
		t.Errorf("batch, a message over the limit, then one after it:\n%s", out.String())
	}
}
