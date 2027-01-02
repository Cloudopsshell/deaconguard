package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
)

// maxText is the most a tool returns at once: assistants have limited room,
// and a narrower question gets a better answer.
const maxText = 100 << 10

type tool struct {
	name, title, description string
	properties               map[string]any
	required                 []string
	// changes: the tool starts something on the server.
	changes bool
	run     func(context.Context, *Server, json.RawMessage) (string, error)
}

func (t tool) describe() map[string]any {
	schema := map[string]any{"type": "object", "properties": t.properties, "additionalProperties": false}
	if t.properties == nil {
		schema["properties"] = map[string]any{}
	}
	if len(t.required) > 0 {
		schema["required"] = t.required
	}
	return map[string]any{
		"name": t.name, "title": t.title, "description": t.description, "inputSchema": schema,
		"annotations": map[string]any{"title": t.title, "readOnlyHint": !t.changes, "destructiveHint": false,
			"idempotentHint": !t.changes, "openWorldHint": false},
	}
}

func text(kind, description string) map[string]any {
	return map[string]any{"type": kind, "description": description}
}

var (
	hostProperty     = text("string", "The host: its ID, name or address, as list_hosts shows them.")
	severityProperty = map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"},
		"description": "Only findings at or above this severity."}
	limitProperty = map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "At most this many, most severe first (50 by default)."}
)

func (s *Server) tools() []tool {
	list := []tool{
		{name: "get_summary", title: "Summary",
			description: "The dashboard's numbers across every host: how many hosts, vulnerabilities to fix, known exploited ones, overdue fixes, and findings by severity. Start here for \"how are we doing\".",
			run: func(ctx context.Context, s *Server, _ json.RawMessage) (string, error) {
				var summary any
				if err := s.api.Get(ctx, "/api/summary", nil, &summary); err != nil {
					return "", err
				}
				return encode(summary)
			}},
		{name: "list_hosts", title: "List hosts",
			description: "Every host DeaconGuard checks (servers, Macs, Kubernetes clusters), with its operating system, tags, agent version and its latest scan: when, which checks, and findings by severity. Use the IDs or names with the other tools.",
			properties:  map[string]any{"tag": text("string", "Only hosts with this tag.")},
			run:         listHosts},
		{name: "get_host", title: "Host details",
			description: "One host: its details, agent, latest results and scan history.",
			properties:  map[string]any{"host": hostProperty}, required: []string{"host"},
			run: func(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
				var input struct{ Host string }
				if err := decode(arguments, &input); err != nil {
					return "", err
				}
				id, err := s.hostID(ctx, input.Host)
				if err != nil {
					return "", err
				}
				var host map[string]any
				if err := s.api.Get(ctx, "/api/hosts/"+url.PathEscape(id), nil, &host); err != nil {
					return "", err
				}
				return encode(host)
			}},
		{name: "get_findings", title: "Findings of a scan",
			description: "What a scan found, most severe first: vulnerable packages and every other check's findings (configuration, malware, secrets, Docker, attack paths and more), each with what to do about it. " +
				"Give a host for its latest scan, or a scan ID. Narrow it with check, min_severity or search.",
			properties: map[string]any{"host": hostProperty, "scan_id": text("string", "A scan's ID, from get_host's history."),
				"check":        text("string", "Only this check's findings, such as packages, config, malware, secrets, docker, paths, hardening or kubernetes."),
				"min_severity": severityProperty, "search": text("string", "Only findings whose title, package, rule or evidence contains this text."),
				"limit": limitProperty},
			run: getFindings},
		{name: "list_vulnerabilities", title: "Vulnerabilities",
			description: "Vulnerabilities (CVEs) across every host, most urgent first, with whether they are known to be exploited (KEV), how likely (EPSS), CVSS, the fix deadline and how many hosts have them. Give a CVE for the hosts and packages it affects.",
			properties: map[string]any{"cve": text("string", "One CVE, such as CVE-2024-3094."), "min_severity": severityProperty,
				"exploited": text("boolean", "Only those known to be exploited."), "limit": limitProperty},
			run: listVulnerabilities},
		{name: "get_live_detection", title: "Live detection",
			description: "A host's live detection: whether it runs, and its latest alerts (suspicious programs, files, network connections, privilege changes), newest first. Use get_alert_steps for what to do about one.",
			properties:  map[string]any{"host": hostProperty, "limit": limitProperty}, required: []string{"host"},
			run: getLive},
		{name: "get_alert_steps", title: "What to do about an alert",
			description: "The steps to take about a live detection alert, in order, with commands for a person to review and run. DeaconGuard never runs them.",
			properties:  map[string]any{"alert_id": text("string", "The alert's ID, from get_live_detection.")}, required: []string{"alert_id"},
			run: func(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
				var input struct {
					AlertID string `json:"alert_id"`
				}
				if err := decode(arguments, &input); err != nil {
					return "", err
				}
				if strings.TrimSpace(input.AlertID) == "" {
					return "", errors.New("give alert_id")
				}
				var steps any
				if err := s.api.Get(ctx, "/api/live/alerts/"+url.PathEscape(input.AlertID)+"/steps", nil, &steps); err != nil {
					return "", err
				}
				return encode(steps)
			}},
		{name: "get_cluster", title: "Kubernetes cluster",
			description: "A Kubernetes cluster's nodes, namespaces, workloads, pods and containers, with the problems in each, and admission: the deploys its webhook warned about or blocked, with who made them and why.",
			properties:  map[string]any{"host": text("string", "The cluster, as list_hosts shows it.")}, required: []string{"host"},
			run: func(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
				var input struct{ Host string }
				if err := decode(arguments, &input); err != nil {
					return "", err
				}
				id, err := s.hostID(ctx, input.Host)
				if err != nil {
					return "", err
				}
				var cluster any
				if err := s.api.Get(ctx, "/api/hosts/"+url.PathEscape(id)+"/cluster", nil, &cluster); err != nil {
					return "", err
				}
				// Admission decisions come from 1.47.0; an older server has none, which isn't an error.
				var admission any
				if err := s.api.Get(ctx, "/api/hosts/"+url.PathEscape(id)+"/admission", nil, &admission); err == nil {
					if view, ok := cluster.(map[string]any); ok {
						view["admission"] = admission
					}
				}
				return encode(cluster)
			}},
		{name: "list_images", title: "Registry images",
			description: "The registry images DeaconGuard checks, each with its latest scan: vulnerabilities by severity and who signed it.",
			run: func(ctx context.Context, s *Server, _ json.RawMessage) (string, error) {
				var images any
				if err := s.api.Get(ctx, "/api/images", nil, &images); err != nil {
					return "", err
				}
				return encode(images)
			}},
	}
	if s.allowScans {
		list = append(list, tool{name: "start_scan", title: "Start a scan", changes: true,
			description: "Start a scan of a host. Scans only read the machine. It needs an API token with the Operator role. Returns the scan's ID: its results come with get_findings once it has finished, usually within a few minutes.",
			properties: map[string]any{"host": hostProperty, "checks": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "Which checks, such as packages, libraries, containers, config, malware, secrets, docker or hardening; packages alone by default."}},
			required: []string{"host"}, run: startScan})
	}
	return list
}

func decode(arguments json.RawMessage, value any) error {
	if err := json.Unmarshal(arguments, value); err != nil {
		return fmt.Errorf("the arguments don't fit this tool: %v", err)
	}
	return nil
}

// encode gives the assistant compact JSON, cut short with a note when it
// is too long.
func encode(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if len(data) > maxText {
		return string(data[:maxText]) + "\n\n[Cut at 100 KB. Ask for less: one host, one check, a higher min_severity or a lower limit.]", nil
	}
	return string(data), nil
}

// hostID finds a host by its ID, name or address.
func (s *Server) hostID(ctx context.Context, wanted string) (string, error) {
	wanted = strings.TrimSpace(wanted)
	if wanted == "" {
		return "", errors.New("give a host: its ID, name or address, as list_hosts shows them")
	}
	var hosts []map[string]any
	if err := s.api.Get(ctx, "/api/hosts", nil, &hosts); err != nil {
		return "", err
	}
	var matches []string
	for _, host := range hosts {
		if field(host, "id") == wanted {
			return wanted, nil
		}
		for _, name := range []string{"name", "hostname", "address"} {
			if value := field(host, name); value != "" && strings.EqualFold(value, wanted) {
				matches = append(matches, field(host, "id"))
				break
			}
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no host is called %q; list_hosts shows them", wanted)
	case 1:
		return matches[0], nil
	}
	return "", fmt.Errorf("%d hosts are called %q; use one of their IDs: %s", len(matches), wanted, strings.Join(matches, ", "))
}

func field(value map[string]any, name string) string {
	text, _ := value[name].(string)
	return text
}

func pick(value map[string]any, names ...string) map[string]any {
	picked := map[string]any{}
	for _, name := range names {
		if v, ok := value[name]; ok && v != nil && v != "" {
			picked[name] = v
		}
	}
	return picked
}

func listHosts(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
	var input struct{ Tag string }
	if err := decode(arguments, &input); err != nil {
		return "", err
	}
	var hosts []map[string]any
	if err := s.api.Get(ctx, "/api/hosts", nil, &hosts); err != nil {
		return "", err
	}
	var list []map[string]any
	for _, host := range hosts {
		if input.Tag != "" && !hasTag(host["tags"], input.Tag) {
			continue
		}
		entry := pick(host, "id", "name", "hostname", "address", "kind", "tags", "agent", "cluster_id", "disconnected")
		if scan, ok := host["last_scan"].(map[string]any); ok {
			entry["last_scan"] = pick(scan, "id", "status", "finished_at", "os", "checks", "finding_count", "severity", "exploit", "lifecycle")
		}
		list = append(list, entry)
	}
	if list == nil {
		list = []map[string]any{}
	}
	return encode(map[string]any{"hosts": list, "count": len(list)})
}

func hasTag(tags any, wanted string) bool {
	list, _ := tags.([]any)
	for _, tag := range list {
		switch tag := tag.(type) {
		case string:
			if strings.EqualFold(tag, wanted) {
				return true
			}
		case map[string]any:
			if strings.EqualFold(field(tag, "name"), wanted) {
				return true
			}
		}
	}
	return false
}

var severityRank = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

func rank(value any) int {
	text, _ := value.(string)
	return severityRank[strings.ToUpper(text)]
}

func minimum(severity string) (int, error) {
	if severity == "" {
		return 0, nil
	}
	if r, ok := severityRank[strings.ToUpper(severity)]; ok {
		return r, nil
	}
	return 0, fmt.Errorf("min_severity is critical, high, medium or low, not %q", severity)
}

func limited(limit int) int {
	if limit <= 0 {
		return 50
	}
	return min(limit, 500)
}

func getFindings(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
	var input struct {
		Host        string
		ScanID      string `json:"scan_id"`
		Check       string
		MinSeverity string `json:"min_severity"`
		Search      string
		Limit       int
	}
	if err := decode(arguments, &input); err != nil {
		return "", err
	}
	least, err := minimum(input.MinSeverity)
	if err != nil {
		return "", err
	}
	scanID := strings.TrimSpace(input.ScanID)
	if scanID == "" {
		id, err := s.hostID(ctx, input.Host)
		if err != nil {
			return "", err
		}
		var host map[string]any
		if err := s.api.Get(ctx, "/api/hosts/"+url.PathEscape(id), nil, &host); err != nil {
			return "", err
		}
		scan, _ := host["last_scan"].(map[string]any)
		if scanID = field(scan, "id"); scanID == "" {
			return "", fmt.Errorf("%s has not been scanned yet", input.Host)
		}
	}
	var answer struct {
		Scan   map[string]any `json:"scan"`
		Report struct {
			Findings     []map[string]any          `json:"findings"`
			CheckResults map[string]map[string]any `json:"check_results"`
		} `json:"report"`
	}
	if err := s.api.Get(ctx, "/api/scans/"+url.PathEscape(scanID), nil, &answer); err != nil {
		return "", err
	}
	type found struct {
		check   string
		finding map[string]any
	}
	var all []found
	for _, finding := range answer.Report.Findings {
		all = append(all, found{"packages", finding})
	}
	checks := map[string]any{}
	names := make([]string, 0, len(answer.Report.CheckResults))
	for name := range answer.Report.CheckResults {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		result := answer.Report.CheckResults[name]
		checks[name] = pick(result, "status", "summary", "notes", "error")
		list, _ := result["findings"].([]any)
		for _, item := range list {
			if finding, ok := item.(map[string]any); ok {
				all = append(all, found{name, finding})
			}
		}
	}
	search := strings.ToLower(strings.TrimSpace(input.Search))
	var matching []found
	counts := map[string]map[string]int{}
	for _, f := range all {
		if input.Check != "" && !strings.EqualFold(f.check, input.Check) {
			continue
		}
		if rank(f.finding["severity"]) < least {
			continue
		}
		if search != "" {
			hit := false
			for _, name := range []string{"title", "id", "rule", "package", "evidence", "container", "image", "path"} {
				if strings.Contains(strings.ToLower(fmt.Sprint(f.finding[name])), search) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		matching = append(matching, f)
		if counts[f.check] == nil {
			counts[f.check] = map[string]int{}
		}
		severity, _ := f.finding["severity"].(string)
		counts[f.check][strings.ToLower(severity)]++
	}
	sort.SliceStable(matching, func(i, j int) bool {
		return rank(matching[i].finding["severity"]) > rank(matching[j].finding["severity"])
	})
	limit := limited(input.Limit)
	shown := make([]map[string]any, 0, min(limit, len(matching)))
	for _, f := range matching[:min(limit, len(matching))] {
		entry := map[string]any{"check": f.check}
		for key, value := range f.finding {
			entry[key] = value
		}
		shown = append(shown, entry)
	}
	return encode(map[string]any{
		"scan":     pick(answer.Scan, "id", "host_id", "address", "status", "started_at", "finished_at", "os", "checks", "error"),
		"checks":   checks,
		"matching": len(matching), "shown": len(shown), "counts": counts, "findings": shown,
	})
}

func listVulnerabilities(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
	var input struct {
		CVE         string
		MinSeverity string `json:"min_severity"`
		Exploited   bool
		Limit       int
	}
	if err := decode(arguments, &input); err != nil {
		return "", err
	}
	if cve := strings.TrimSpace(input.CVE); cve != "" {
		var affected any
		if err := s.api.Get(ctx, "/api/vulnerabilities/"+url.PathEscape(strings.ToUpper(cve)), nil, &affected); err != nil {
			return "", err
		}
		return encode(affected)
	}
	least, err := minimum(input.MinSeverity)
	if err != nil {
		return "", err
	}
	var all []map[string]any
	if err := s.api.Get(ctx, "/api/vulnerabilities", nil, &all); err != nil {
		return "", err
	}
	matching := slices.DeleteFunc(all, func(v map[string]any) bool {
		kev, _ := v["kev"].(bool)
		return rank(v["severity"]) < least || input.Exploited && !kev
	})
	limit := limited(input.Limit)
	return encode(map[string]any{"matching": len(matching), "shown": min(limit, len(matching)), "vulnerabilities": matching[:min(limit, len(matching))]})
}

func getLive(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
	var input struct {
		Host  string
		Limit int
	}
	if err := decode(arguments, &input); err != nil {
		return "", err
	}
	id, err := s.hostID(ctx, input.Host)
	if err != nil {
		return "", err
	}
	var live map[string]any
	if err := s.api.Get(ctx, "/api/hosts/"+url.PathEscape(id)+"/live", nil, &live); err != nil {
		return "", err
	}
	if alerts, ok := live["alerts"].([]any); ok {
		limit := limited(input.Limit)
		live["alert_count"] = len(alerts)
		live["alerts"] = alerts[:min(limit, len(alerts))]
	}
	return encode(live)
}

func startScan(ctx context.Context, s *Server, arguments json.RawMessage) (string, error) {
	var input struct {
		Host   string
		Checks []string
	}
	if err := decode(arguments, &input); err != nil {
		return "", err
	}
	id, err := s.hostID(ctx, input.Host)
	if err != nil {
		return "", err
	}
	if len(input.Checks) == 0 {
		input.Checks = []string{"packages"}
	}
	var scan map[string]any
	if err := s.api.Post(ctx, "/api/hosts/"+url.PathEscape(id)+"/scans", map[string]any{"checks": input.Checks}, &scan); err != nil {
		return "", err
	}
	return encode(map[string]any{"scan_id": field(scan, "id"), "status": scan["status"], "checks": input.Checks,
		"next": "Call get_findings with this scan_id once it has finished; status running means it hasn't yet."})
}
