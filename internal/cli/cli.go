package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/term"

	"deaconguard/internal/agent"
	"deaconguard/internal/agentversion"
	"deaconguard/internal/buildinfo"
	"deaconguard/internal/checks"
	"deaconguard/internal/live"
	"deaconguard/internal/local"
	"deaconguard/internal/sbom"
	"deaconguard/internal/scan"
	"deaconguard/internal/store"
	"deaconguard/internal/yararules"
)

func Run(arguments []string, input io.Reader, output, diagnostics io.Writer) int {
	if input == nil {
		input = os.Stdin
	}
	if output == nil {
		output = os.Stdout
	}
	if diagnostics == nil {
		diagnostics = os.Stderr
	}
	if len(arguments) == 0 {
		usage(diagnostics)
		return 2
	}
	var err error
	switch arguments[0] {
	case "host":
		err = runHost(arguments[1:], output)
	case "scan":
		err = runScan(arguments[1:], input, output, diagnostics)
	case "audit":
		err = runAudit(arguments[1:], output, diagnostics)
	case "report":
		err = runReport(arguments[1:], output)
	case "sbom":
		err = runSBOM(arguments[1:], output)
	case "image":
		err = runImage(arguments[1:], input, output, diagnostics)
	case "config":
		err = runConfig(arguments[1:], input, output, diagnostics)
	case "secrets":
		err = runSecrets(arguments[1:], output, diagnostics)
	case "kube":
		err = runKube(arguments[1:], output, diagnostics)
	case "net":
		err = runNet(arguments[1:], output, diagnostics)
	case "tls":
		err = runTLS(arguments[1:], output, diagnostics)
	case "web":
		err = runWeb(arguments[1:], output, diagnostics)
	case "serve":
		err = runServe(arguments[1:], output)
	case "record-stop":
		// Not in the help: the server service runs it as ExecStopPost.
		err = runRecordStop()
	case "user":
		err = runUser(arguments[1:], input, output, diagnostics)
	case "agent":
		err = runAgent(arguments[1:], output, diagnostics)
	case "token":
		err = runToken(arguments[1:], output)
	case "setup":
		err = runSetup(arguments[1:], output, diagnostics)
	case "mcp":
		err = runMCP(arguments[1:], input, output, diagnostics)
	case "version", "--version", "-v":
		fmt.Fprintln(output, buildinfo.String())
		return 0
	case "help", "--help", "-h":
		usage(output)
		return 0
	default:
		err = fmt.Errorf("unknown command %q", arguments[0])
	}
	if errors.Is(err, errFindings) {
		fmt.Fprintf(diagnostics, "deaconguard: %v\n", err)
		return 4
	}
	if err != nil {
		fmt.Fprintf(diagnostics, "deaconguard: %v\n", err)
		if errors.Is(err, agent.ErrRemoved) {
			// The agent service does not restart on this status. launchd
			// can't spare one status, but restarts only on failure, so on a
			// Mac a removed agent exits successfully.
			if runtime.GOOS == "darwin" {
				return 0
			}
			return 3
		}
		return 1
	}
	return 0
}

func runHost(arguments []string, output io.Writer) error {
	if len(arguments) == 0 {
		return fmt.Errorf("host requires add, list, sudo, or remove")
	}
	switch arguments[0] {
	case "add":
		// Registers this machine; --local is accepted for scripts written for 0.2 previews.
		allowSudo := false
		for _, argument := range arguments[1:] {
			switch argument {
			case "--allow-sudo":
				allowSudo = true
			case "--local":
			default:
				return fmt.Errorf("deaconguard host add registers this machine and takes no address; to scan another machine, install the DeaconGuard agent on it and enroll it with a server")
			}
		}
		if _, err := local.New(); err != nil {
			return err
		}
		host, err := store.AddLocalHost(local.Hostname(), local.Username())
		if err != nil {
			return err
		}
		if allowSudo {
			if host, err = store.SetAllowSudo(host.ID, true); err != nil {
				return err
			}
		}
		fmt.Fprintf(output, "Added %s (%s)\n", host.Address, host.ID)
	case "sudo":
		if len(arguments) != 3 || (arguments[2] != "on" && arguments[2] != "off") {
			return fmt.Errorf("usage: deaconguard host sudo HOST_ID on|off")
		}
		host, err := store.SetAllowSudo(arguments[1], arguments[2] == "on")
		if err != nil {
			return err
		}
		fmt.Fprintf(output, "Sudo for deeper checks on %s: %s\n", host.Address, arguments[2])
	case "list":
		hosts, err := store.HostSummaries()
		if err != nil {
			return err
		}
		if len(hosts) == 0 {
			fmt.Fprintln(output, "No hosts registered. Run deaconguard host add to add this machine, or enroll agents: deaconguard token create")
			return nil
		}
		outdated := 0
		// A cluster's nodes are listed under it.
		clusters := map[string]bool{}
		nodes := map[string][]store.HostSummary{}
		for _, host := range hosts {
			if host.IsCluster() {
				clusters[host.ID] = true
			}
		}
		var listed []store.HostSummary
		for _, host := range hosts {
			if host.ClusterID != "" && clusters[host.ClusterID] {
				nodes[host.ClusterID] = append(nodes[host.ClusterID], host)
			}
		}
		for _, host := range hosts {
			if host.ClusterID != "" && clusters[host.ClusterID] {
				continue
			}
			listed = append(listed, host)
			listed = append(listed, nodes[host.ID]...)
		}
		for _, host := range listed {
			sudo := ""
			if host.AllowSudo {
				sudo = "  (sudo allowed)"
			}
			if host.Transport == store.TransportAgent {
				prefix := ""
				if host.ClusterID != "" && clusters[host.ClusterID] {
					prefix = "  └ "
				}
				agent := "agent"
				if host.Agent != nil && host.Agent.Version != "" {
					agent += " " + host.Agent.Version
				}
				if host.Agent != nil && host.Agent.Upgrade != nil {
					agent += ", upgrade to " + host.Agent.Upgrade.To
					outdated++
				}
				if line := liveLine(host.Live); line != "" {
					agent += "; " + line
				}
				if prefix != "" {
					agent = "node, follows the cluster; " + agent
					if host.Excluded {
						agent = "node, excluded from the cluster's scans and live detection; " + strings.TrimPrefix(agent, "node, follows the cluster; ")
					}
				}
				fmt.Fprintf(output, "%s%s  %s  (%s)\n", prefix, host.ID, host.Address, agent)
				continue
			}
			fmt.Fprintf(output, "%s  this machine (%s, as %s)%s\n", host.ID, host.Address, host.Username, sudo)
		}
		if outdated > 0 {
			fmt.Fprintf(output, "\n%s older than this server, DeaconGuard %s. On each machine installed with the install script, run:\n  %s\n"+
				"In Kubernetes, upgrade the Helm release or the Kustomize image tag. See https://docs.deaconguard.io/installation/upgrade\n",
				countAgents(outdated), store.ServerVersion, agentversion.InstallCommand(store.ServerVersion))
		}
	case "this-server":
		// Not in the help: deaconguard setup server runs it to mark the agent
		// host of the server's own machine.
		if len(arguments) != 2 {
			return fmt.Errorf("usage: deaconguard host this-server HOST_ID")
		}
		merged, err := store.AdoptThisServer(arguments[1])
		if err != nil {
			return err
		}
		if merged {
			fmt.Fprintln(output, "Moved this machine's earlier scans, log entries and schedules to its agent host.")
		}
	case "remove":
		if len(arguments) != 2 {
			return fmt.Errorf("usage: deaconguard host remove HOST_ID")
		}
		host, err := store.RemoveHost(arguments[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(output, "Removed %s (%s)\n", host.Address, host.ID)
	default:
		return fmt.Errorf("unknown host action %q", arguments[0])
	}
	return nil
}

func runScan(arguments []string, input io.Reader, output, diagnostics io.Writer) error {
	selected := []string{checks.Packages}
	remaining := make([]string, 0, len(arguments))
	scanLocal, allowSudo := false, false
	for index := 0; index < len(arguments); index++ {
		switch arguments[index] {
		case "--local":
			scanLocal = true
			continue
		case "--allow-sudo":
			allowSudo = true
			continue
		}
		if arguments[index] != "--checks" {
			remaining = append(remaining, arguments[index])
			continue
		}
		if index+1 >= len(arguments) {
			return fmt.Errorf("--checks requires a comma-separated list such as packages,libraries,containers,integrity,malware,config,changes,paths,secrets,quantum,docker,hardening,antivirus (add yara for the advanced antivirus scan)")
		}
		index++
		selected = strings.Split(arguments[index], ",")
	}
	selected, err := checks.Normalize(selected)
	if err != nil {
		return err
	}
	var host store.Host
	var asJSON bool
	if scanLocal {
		// A one-off scan of this machine; it is saved but not tied to a registered host.
		for _, argument := range remaining {
			if argument != "--json" {
				return fmt.Errorf("usage: deaconguard scan --local [--allow-sudo] [--checks LIST] [--json]")
			}
			asJSON = true
		}
		host = store.Host{Address: local.Hostname(), Username: local.Username(), Transport: store.TransportLocal, AllowSudo: allowSudo}
	} else {
		if allowSudo {
			return fmt.Errorf("--allow-sudo applies to --local scans; for a registered host use: deaconguard host sudo HOST_ID on")
		}
		var hostID string
		if hostID, asJSON, err = parseIDAndJSON(remaining, "scan"); err != nil {
			return err
		}
		if host, err = store.GetHost(hostID); err != nil {
			return err
		}
		if host.Transport == store.TransportAgent {
			return scanThroughAgent(host, selected, asJSON, output, diagnostics)
		}
	}
	report, err := scan.Run(host, selected, scan.Options{
		SudoPassword: terminalSecret(fmt.Sprintf("[sudo] password for %s on %s: ", host.Username, host.Address), diagnostics),
		YARARules:    yararules.Provider(),
	})
	if err != nil {
		return err
	}
	// Round-trip through JSON so the saved and printed report match what
	// `deaconguard report` later reads back.
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		return err
	}
	saved, err := store.SaveReport(payload)
	if err != nil {
		return err
	}
	return showReport(saved, asJSON, output)
}

func runReport(arguments []string, output io.Writer) error {
	reportID, asJSON, err := parseIDAndJSON(arguments, "report")
	if err != nil {
		return err
	}
	report, err := store.GetReport(reportID)
	if err != nil {
		return err
	}
	return showReport(report, asJSON, output)
}

// runSBOM prints a scan's software bill of materials as CycloneDX (the
// default) or SPDX JSON.
func runSBOM(arguments []string, output io.Writer) error {
	usage := fmt.Errorf("usage: deaconguard sbom SCAN_ID [--format cyclonedx|spdx|cbom]")
	id, format := "", sbom.CycloneDX
	for index := 0; index < len(arguments); index++ {
		switch argument := arguments[index]; {
		case argument == "--format" && index+1 < len(arguments):
			index++
			format = arguments[index]
		case strings.HasPrefix(argument, "--format="):
			format = strings.TrimPrefix(argument, "--format=")
		case strings.HasPrefix(argument, "-") || id != "":
			return usage
		default:
			id = argument
		}
	}
	if id == "" {
		return usage
	}
	report, err := store.GetFullReport(id)
	if err != nil {
		return err
	}
	var contents []byte
	if format == "cbom" {
		contents, _, err = sbom.BuildCBOM(report)
	} else {
		contents, _, err = sbom.Build(report, format)
	}
	if err != nil {
		return err
	}
	_, err = output.Write(contents)
	return err
}

func parseIDAndJSON(arguments []string, command string) (string, bool, error) {
	id := ""
	asJSON := false
	for _, argument := range arguments {
		if argument == "--json" {
			asJSON = true
			continue
		}
		if strings.HasPrefix(argument, "-") {
			return "", false, fmt.Errorf("unknown %s option %q", command, argument)
		}
		if id != "" {
			return "", false, fmt.Errorf("usage: deaconguard %s ID [--json]", command)
		}
		id = argument
	}
	if id == "" {
		return "", false, fmt.Errorf("usage: deaconguard %s ID [--json]", command)
	}
	return id, asJSON, nil
}

func showReport(report map[string]any, asJSON bool, output io.Writer) error {
	if asJSON {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	fmt.Fprintf(output, "Report: %v\nHost: %v (%v)\nScanned: %v\n", report["report_id"], report["address"], report["os"], report["scanned_at"])
	showCheckResults(report, output)
	if _, packages := report["finding_count"]; !packages {
		return nil
	}
	fmt.Fprintf(output, "\nPackage vulnerabilities: %v findings\n", report["finding_count"])
	if counts, ok := report["fix_counts"].(map[string]any); ok {
		for _, line := range fixLines {
			if count, _ := counts[line.state].(float64); count > 0 {
				fmt.Fprintf(output, "  %5.0f %s\n", count, line.text)
			}
		}
	}
	fmt.Fprintf(output, "Coverage: %v\nRelease support: %v\n", report["coverage"], report["maintenance"])
	if database, ok := report["advisory_database"].(map[string]any); ok {
		freshness := "current"
		if stale, _ := database["feed_stale"].(bool); stale {
			freshness = "STALE"
		}
		fmt.Fprintf(output, "Advisory data: %s, age %v hours\n", freshness, database["feed_age_hours"])
	}
	// A Mac's findings are updates, not CVEs, so exploit data doesn't apply.
	if data, ok := report["exploit_data"].(map[string]any); ok && report["package_manager"] != "softwareupdate" {
		parts := []string{}
		for _, source := range []struct{ key, name, what string }{{"kev", "CISA KEV", "catalog"}, {"epss", "EPSS", "scores of"}} {
			values, _ := data[source.key].(map[string]any)
			if values != nil && values["available"] == true {
				parts = append(parts, fmt.Sprintf("%s %s %v", source.name, source.what, values["version"]))
			} else {
				parts = append(parts, source.name+" unavailable")
			}
		}
		fmt.Fprintf(output, "Exploit data: %s\n", strings.Join(parts, "; "))
	}
	if unsupported, ok := report["unsupported_cves"].([]any); ok && len(unsupported) > 0 {
		fmt.Fprintf(output, "Rules not fully evaluated: %d\n", len(unsupported))
		for _, value := range unsupported {
			item, ok := value.(map[string]any)
			if ok {
				fmt.Fprintf(output, "  NOT EVALUATED %v: %v\n", item["id"], item["reason"])
			}
		}
	}
	if findings, ok := report["findings"].([]any); ok {
		// Known and likely exploited first, as the dashboard lists them.
		rank := map[any]int{"exploited": 0, "likely": 1}
		sort.SliceStable(findings, func(a, b int) bool {
			left, _ := findings[a].(map[string]any)
			right, _ := findings[b].(map[string]any)
			leftRank, leftFound := rank[left["priority"]]
			rightRank, rightFound := rank[right["priority"]]
			if !leftFound {
				leftRank = 2
			}
			if !rightFound {
				rightRank = 2
			}
			return leftRank < rightRank
		})
		for _, value := range findings {
			item, ok := value.(map[string]any)
			if !ok {
				continue
			}
			fixed := item["fixed_version"]
			if fixed == nil || fixed == "" {
				fixed = "no fix published yet"
			}
			action := ""
			for _, line := range fixLines {
				if item["fix"] == line.state && line.state != "available" && line.state != "none" {
					action = "  [" + line.short + "]"
				}
			}
			if exploit, ok := item["exploit"].(map[string]any); ok {
				if exploit["kev"] == true {
					action += "  [KNOWN EXPLOITED]"
				} else if epss, ok := exploit["epss"].(float64); ok && epss >= 0.1 {
					action += fmt.Sprintf("  [EPSS %.0f%%]", epss*100)
				}
			}
			fmt.Fprintf(output, "%-8v %-18v %v %v -> %v%s\n", item["severity"], item["id"], item["package"], item["installed_version"], fixed, action)
		}
	}
	return nil
}

// fixLines describe the fix states, in the order the summary lists them.
var fixLines = []struct{ state, text, short string }{
	{"available", "fixed by installing updates", "update"},
	{"reboot", "fixed by restarting into the already-installed kernel", "restart"},
	{"old_kernel", "in old kernels that are installed but not running; remove them to clear", "old kernel"},
	{"ubuntu_pro", "fixed only in Ubuntu Pro (ESM)", "Ubuntu Pro"},
	{"none", "with no fix published by the distribution yet; updating cannot help until it is", "no fix yet"},
}

func showCheckResults(report map[string]any, output io.Writer) {
	results, ok := report["check_results"].(map[string]any)
	if !ok {
		return
	}
	for _, definition := range checks.Definitions() {
		result, ok := results[definition.ID].(map[string]any)
		if !ok {
			continue
		}
		access := "without sudo"
		if privileged, _ := result["privileged"].(bool); privileged {
			access = "with sudo"
		}
		fmt.Fprintf(output, "\n%s: %v (%s) - %v\n", definition.Name, result["status"], access, result["summary"])
		if message, _ := result["error"].(string); message != "" {
			fmt.Fprintf(output, "  ERROR %s\n", message)
		}
		if findings, ok := result["findings"].([]any); ok {
			for _, value := range findings {
				if finding, ok := value.(map[string]any); ok {
					fmt.Fprintf(output, "  %-8v %v: %v\n", finding["severity"], finding["title"], finding["evidence"])
				}
			}
		}
		if notes, ok := result["notes"].([]any); ok {
			for _, note := range notes {
				fmt.Fprintf(output, "  note: %v\n", note)
			}
		}
	}
}

func usage(output io.Writer) {
	fmt.Fprintln(output, `DeaconGuard scans Linux machines against official security advisories. A
server, which runs without root, collects results from agents, which scan
their machines as root; the server's own machine has an agent too. On a
single machine, deaconguard serve and deaconguard scan --local work alone.

Scanning:
  deaconguard host add [--allow-sudo]    register this machine (Linux)
  deaconguard host list                  with agent versions; marks agents to upgrade
  deaconguard host sudo HOST_ID on|off
  deaconguard host remove HOST_ID        for an agent host, also revokes its agent
  deaconguard scan HOST_ID [--checks packages,libraries,containers,integrity,malware,config,changes,paths,secrets,quantum,docker,hardening,antivirus,yara] [--json]
                                       yara is the advanced antivirus scan; it runs ClamAV too
  deaconguard scan --local [--allow-sudo] [--checks LIST] [--json]   scan this machine without registering it
  deaconguard report REPORT_ID [--json]
  deaconguard sbom SCAN_ID [--format cyclonedx|spdx|cbom]   the scan's software bill of materials (CycloneDX by default);
                                       cbom: its keys, certificates and key exchanges (CycloneDX 1.6),
                                       from the Quantum readiness check
  deaconguard image scan IMAGE|PATH [--platform linux/amd64] [--fail-on critical|high|medium|low]
                         [--ignore-unfixed] [--skip-secrets] [--fail-on-license KIND] [--fail-on-quantum]
                         [--fail-on-unsigned] [--signed-by PATTERN] [--signature-key FILE]
                         [--format table|json|sarif|junit|cyclonedx|spdx] [--output FILE]
                                       read an image, without running it, and check it: from its registry
                                       (a login from DEACONGUARD_REGISTRY_USERNAME and _PASSWORD), or a
                                       docker save archive, an OCI layout, or a folder (docker-archive:,
                                       oci:, dir: say which); --fail-on exits with status 4 at or above
                                       that severity, --ignore-unfixed counts only what an update fixes;
                                       also lists secrets left in its layers (masked) and its libraries'
                                       licences; --fail-on-license weak-copyleft, strong-copyleft,
                                       network-copyleft or not-open-source exits with status 4 too, as
                                       does --fail-on-quantum when its OpenSSL or OpenSSH has no
                                       post-quantum key exchange; for an image in a registry, also
                                       checks who signed it (Sigstore): --fail-on-unsigned exits with
                                       status 4 without a verified signature, --signed-by without one
                                       by that signer (* stands for any text), and --signature-key
                                       gives the publisher's public key for an image signed with one
  deaconguard config scan PATH... [--fail-on SEVERITY] [--skip RULE,...] [--format table|json|sarif|junit] [--output FILE]
                                       check Dockerfiles, Kubernetes manifests, Terraform (.tf, .tf.json,
                                       saved plans from terraform show -json) and CloudFormation
                                       templates (folders are walked; - reads helm template, kubectl
                                       kustomize or terraform show -json output); exits with status 4
                                       at or above --fail-on
  deaconguard config rules             list the rules
  deaconguard secrets scan PATH... [--fail-on SEVERITY] [--skip RULE,...] [--format table|json|sarif|junit] [--output FILE]
                                       look for passwords, private keys and tokens in a project's files,
                                       shown masked; .git, node_modules, vendor and test folders are
                                       skipped; "deaconguard:ignore" on a line skips it
  deaconguard secrets rules            list the rules
  deaconguard kube scan [--kubeconfig FILE] [--context NAME] [--include-system] [--images]
                         [--fail-on SEVERITY] [--skip RULE,...] [--format table|json|sarif|junit] [--output FILE]
                                       check a Kubernetes cluster through its API, read-only: workloads,
                                       RBAC, namespaces, the version and its CVEs, the API server's
                                       settings, and with --images the images that run
  deaconguard tls check HOST[:PORT]... [--fail-on SEVERITY] [--fail-on-quantum] [--format table|json|sarif|junit] [--output FILE]
                                       check TLS services: certificate expiry, trust and name, old
                                       protocols, weak ciphers and keys, post-quantum key exchange
                                       (handshakes only); --fail-on-quantum exits with status 4 when
                                       a service has no post-quantum key exchange
  deaconguard net scan TARGET... [--ports default|LIST] [--tls] [--web [--no-paths]] [--concurrency N] [--max-addresses N]
                         [--fail-on SEVERITY] [--fail-on-quantum] [--format table|json|sarif|junit] [--output FILE]
                                       find open ports on addresses, ranges (10.0.0.0/24) or names,
                                       what answers there, and exposed databases, Docker, kubelets or
                                       cleartext logins; --tls also checks TLS services and SSH key
                                       exchange (--fail-on-quantum fails on any without a post-quantum
                                       one); --web also checks each web site found;
                                       scan only networks you own or may test
  deaconguard web check URL... [--no-paths] [--timeout 5s]
                         [--fail-on SEVERITY] [--format table|json|sarif|junit] [--output FILE]
                                       check web sites without logging in: published .git and .env
                                       files, public status and debug pages, CORS, HTTPS redirects,
                                       cookies and security headers (about 15 GET requests a site)
  deaconguard audit HOST_ID [--advanced] [--json]
                                       handover audit: every check, the hardening baseline,
                                       and a grade; --advanced adds the YARA antivirus scan
  deaconguard audit --local [--allow-sudo] [--advanced] [--json]   audit this machine

Setup (as root, after installing the .deb or .rpm; install.sh runs these):
  deaconguard setup server [--listen ADDRESS:PORT] [--agent-listen ADDRESS:PORT|off]
                           [--tls-cert FILE --tls-key FILE]
                           [--admin-user NAME] [--admin-password-file FILE]
                           [--no-agent | --with-agent]
                                       create the first account, start the server service,
                                       and an agent that scans this machine as root;
                                       agents get port 8444 unless --agent-listen says
                                       otherwise (off: they share the dashboard's port)
  deaconguard setup agent [--token-file FILE] [--name NAME] [--force]
                                       enroll (asks for the token), start the agent service;
                                       --name (or DEACONGUARD_NAME) is what the dashboard
                                       shows this machine as, instead of its hostname

Web UI and server:
  deaconguard serve                       local web UI at http://127.0.0.1:7480, no sign-in
  deaconguard serve --listen 0.0.0.0:8443 [--agent-listen 0.0.0.0:8444] [--tls-cert FILE --tls-key FILE]
                    [--trusted-proxy CIDR]...
                                       server: HTTPS dashboard with sign-in, agents enroll;
                                       --agent-listen gives agents a port of their own;
                                       --trusted-proxy believes X-Forwarded-For from a
                                       reverse proxy, such as an ingress controller
  deaconguard user add USERNAME [--role admin|operator|viewer] [--password-stdin]
                                       roles: admin (default here), operator, viewer
  deaconguard user passwd USERNAME [--password-stdin]
  deaconguard user role USERNAME admin|operator|viewer
  deaconguard user mfa-reset USERNAME   turn off two-step sign-in (app and passkeys), for a lost phone
  deaconguard user list | remove USERNAME
  deaconguard token create --server-url https://HOST:8443   one-time agent token, valid 24 hours
  deaconguard token create --server-url URL --reusable [--days N] [--name NAME] [--quiet]
                                       a token for many machines, such as a DaemonSet's,
                                       for N days (30 by default, up to 365)

Agent (on each machine to scan):
  deaconguard agent enroll TOKEN [--name NAME] [--force]
                                             enroll with the server that made TOKEN
  deaconguard agent run                      wait for scans (the deaconguard-agent service)
  deaconguard agent status

AI assistants (https://docs.deaconguard.io/usage/ai-assistants):
  deaconguard mcp --url https://HOST:8443 [--token-file FILE] [--ca-file FILE] [--allow-scans]
                                       let an AI assistant (Claude, Cursor, VS Code and other MCP
                                       tools) read DeaconGuard: run by the assistant on your own
                                       computer, it speaks MCP on standard input and output and reads
                                       the server with an API token (Viewer role; --token-file or
                                       DEACONGUARD_API_TOKEN); --ca-file trusts the server's own
                                       certificate; --allow-scans lets it start scans (Operator role)

In a container (https://docs.deaconguard.io/installation/kubernetes):
  DEACONGUARD_ADMIN_USER, DEACONGUARD_ADMIN_PASSWORD_FILE   serve creates the first account
  DEACONGUARD_TRUSTED_PROXIES          like --trusted-proxy, comma-separated
  DEACONGUARD_HOST_ROOT=/host          the agent scans the host mounted there
  DEACONGUARD_ENROLL_TOKEN_FILE        agent run enrolls with this token when needed
  DEACONGUARD_HOSTNAME                 the name the agent reports, such as the node's

  deaconguard version`)
}

// terminalSecret asks for a secret on the terminal without echoing it.
func terminalSecret(prompt string, diagnostics io.Writer) func(retry error) ([]byte, error) {
	return func(retry error) ([]byte, error) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, fmt.Errorf("a sudo password is required; run the scan in a terminal or allow passwordless sudo")
		}
		if retry != nil {
			fmt.Fprintf(diagnostics, "%s. ", retry)
		}
		fmt.Fprint(diagnostics, prompt)
		secret, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(diagnostics)
		if err != nil {
			return nil, fmt.Errorf("read password: %w", err)
		}
		return secret, nil
	}
}

// countAgents says how many agents are, for the host list.
func countAgents(count int) string {
	if count == 1 {
		return "1 agent is"
	}
	return fmt.Sprintf("%d agents are", count)
}

// liveLine says how live detection is doing on a host, for host list.
func liveLine(status *store.LiveStatus) string {
	if status == nil {
		return ""
	}
	if status.Nodes > 0 && status.Enabled {
		return fmt.Sprintf("live detection on %d of %d nodes", status.NodesActive, status.Nodes)
	}
	alerts := status.Alerts24h.Critical + status.Alerts24h.High + status.Alerts24h.Medium + status.Alerts24h.Low
	switch status.State {
	case live.StateActive:
		if alerts > 0 {
			return fmt.Sprintf("live detection active, %d %s in 24 h", alerts, pluralWord(alerts, "alert", "alerts"))
		}
		return "live detection active"
	case live.StateOff:
		return "live detection off"
	case store.LiveAgentTooOld:
		// "upgrade to" already says it.
		return ""
	case store.LiveWaiting, live.StateStarting:
		return "live detection starting"
	}
	return "live detection " + status.State + ": " + status.Reason
}
