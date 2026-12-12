package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"deaconguard/internal/checks"
	"deaconguard/internal/ciout"
	"deaconguard/internal/containers"
	"deaconguard/internal/images"
	"deaconguard/internal/libraries"
	"deaconguard/internal/licenses"
	"deaconguard/internal/sbom"
	"deaconguard/internal/scan"
	"deaconguard/internal/signatures"
)

// errFindings makes a scan exit with status 4: it found what --fail-on,
// --fail-on-license, --fail-on-quantum, --fail-on-unsigned or --signed-by
// asked to fail on.
var errFindings = errors.New("found what a --fail-on option, or --signed-by, asked to fail on")

const imageUsage = "usage: deaconguard image scan IMAGE|PATH [--platform linux/amd64] [--fail-on critical|high|medium|low] [--ignore-unfixed] [--skip-secrets] " +
	"[--fail-on-license weak-copyleft|strong-copyleft|network-copyleft|not-open-source] [--fail-on-quantum] " +
	"[--fail-on-unsigned] [--signed-by PATTERN] [--signature-key FILE] " +
	"[--format table|json|sarif|junit|cyclonedx|spdx] [--output FILE] [--summary FILE]"

// Output formats of `image scan`.
var imageFormats = []string{"table", "json", "sarif", "junit", sbom.CycloneDX, sbom.SPDX}

// runImage handles `deaconguard image scan`: it reads an image from its
// registry, or a local one (a docker save archive, an OCI layout, or a
// folder), without running it, and checks it as a running container is
// checked.
func runImage(arguments []string, input io.Reader, output, diagnostics io.Writer) error {
	if len(arguments) == 0 || arguments[0] != "scan" {
		return errors.New(imageUsage)
	}
	platform := "linux/" + runtime.GOARCH
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		platform = "linux/amd64"
	}
	reference, failOn, format, outputFile, summaryFile, ignoreUnfixed, skipSecrets := "", "", "table", "", "", false, false
	failOnLicense, failOnQuantum := "", false
	failOnUnsigned, checker := false, signatures.Checker{}
	var signedBy []string
	rest := arguments[1:]
	for index := 0; index < len(rest); index++ {
		argument := rest[index]
		value := func() (string, error) {
			if name, v, found := strings.Cut(argument, "="); found && strings.HasPrefix(name, "--") {
				return v, nil
			}
			if index+1 >= len(rest) {
				return "", fmt.Errorf("%s needs a value", argument)
			}
			index++
			return rest[index], nil
		}
		switch {
		case argument == "--json":
			format = "json"
		case argument == "--ignore-unfixed":
			ignoreUnfixed = true
		case argument == "--skip-secrets":
			skipSecrets = true
		case argument == "--fail-on-quantum":
			failOnQuantum = true
		case argument == "--fail-on-unsigned":
			failOnUnsigned = true
		case strings.HasPrefix(argument, "--signed-by"):
			v, err := value()
			if err != nil {
				return err
			}
			if strings.Trim(v, "* ") == "" {
				return errors.New("--signed-by is who must have signed the image, such as 'https://github.com/acme/shop/*'")
			}
			signedBy = append(signedBy, v)
		case strings.HasPrefix(argument, "--signature-key"):
			v, err := value()
			if err != nil {
				return err
			}
			data, err := os.ReadFile(v)
			if err != nil {
				return fmt.Errorf("--signature-key: %w", err)
			}
			key, err := signatures.ParseKey(data)
			if err != nil {
				return fmt.Errorf("--signature-key %s: %w", v, err)
			}
			checker.Keys = append(checker.Keys, key)
		case strings.HasPrefix(argument, "--fail-on-license"):
			v, err := value()
			if err != nil {
				return err
			}
			if !slices.Contains(licenses.Kinds[1:len(licenses.Kinds)-1], v) {
				return errors.New("--fail-on-license is weak-copyleft, strong-copyleft, network-copyleft or not-open-source")
			}
			failOnLicense = v
		case strings.HasPrefix(argument, "--format"):
			v, err := value()
			if err != nil {
				return err
			}
			if !slices.Contains(imageFormats, v) {
				return fmt.Errorf("--format is one of %s", strings.Join(imageFormats, ", "))
			}
			format = v
		case strings.HasPrefix(argument, "--output") || argument == "-o":
			v, err := value()
			if err != nil {
				return err
			}
			outputFile = v
		case strings.HasPrefix(argument, "--summary"):
			v, err := value()
			if err != nil {
				return err
			}
			summaryFile = v
		case strings.HasPrefix(argument, "--platform"):
			v, err := value()
			if err != nil {
				return err
			}
			platform = v
		case strings.HasPrefix(argument, "--fail-on"):
			v, err := value()
			if err != nil {
				return err
			}
			failOn = strings.ToUpper(v)
			if failOn != "CRITICAL" && failOn != "HIGH" && failOn != "MEDIUM" && failOn != "LOW" {
				return errors.New("--fail-on is critical, high, medium or low")
			}
		case strings.HasPrefix(argument, "-") || reference != "":
			return errors.New(imageUsage)
		default:
			reference = argument
		}
	}
	if reference == "" {
		return errors.New(imageUsage)
	}
	if images.IsLocal(reference) && (failOnUnsigned || len(signedBy) > 0 || len(checker.Keys) > 0) {
		return errors.New("--fail-on-unsigned, --signed-by and --signature-key need an image in a registry, where signatures are kept")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	// Progress goes to stderr, so it never mixes with a report on stdout.
	progress := func(line string) { fmt.Fprintln(diagnostics, line) }
	var inventory containers.Inventory
	var resolved images.Resolved
	var signature *signatures.Result
	var err error
	if images.IsLocal(reference) {
		inventory, resolved, err = images.ReadLocal(ctx, reference, platform, progress)
	} else {
		ref, parseErr := images.ParseReference(reference)
		if parseErr != nil {
			return parseErr
		}
		credentials, credentialsErr := environmentCredentials()
		if credentialsErr != nil {
			return credentialsErr
		}
		client := images.NewClient(credentials)
		inventory, resolved, err = images.Read(ctx, client, ref, platform, progress)
		if err == nil {
			progress("Checking who signed the image")
			found := client.Signatures(ctx, resolved, checker)
			signature = &found
		}
	}
	if err != nil {
		return err
	}
	progress("Checking the image's packages and libraries")
	check := scan.CheckImage(inventory)
	result := check.Result
	result.Signature = signature
	if skipSecrets {
		result.Secrets = nil
	}
	licensed := reviewLicenses(inventory.Libraries)
	crypto := readImageCrypto(inventory)
	counted := result.Severity
	if ignoreUnfixed {
		counted = result.FixableSeverity
	}
	listed := make([]scan.Vulnerability, 0, len(check.Vulnerabilities))
	for _, v := range check.Vulnerabilities {
		if !ignoreUnfixed || v.Fixable || v.Exploited {
			listed = append(listed, v)
		}
	}

	var report []byte
	switch format {
	case "json":
		var out strings.Builder
		encoder := json.NewEncoder(&out)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		err = encoder.Encode(map[string]any{"image": result.Image, "digest": resolved.Digest, "platform": platform, "result": result,
			"vulnerabilities": vulnerabilityList(listed), "secrets": secretList(result.Secrets), "licenses": licensed, "post_quantum": crypto, "signature": signature})
		report = []byte(out.String())
	case "sarif":
		report, err = ciout.SARIF(append(ciout.ImageItems(result.Image, listed), ciout.SecretItems(result.Image, result.Secrets)...))
	case "junit":
		report, err = ciout.JUnit(result.Image, append(ciout.ImageItems(result.Image, listed), ciout.SecretItems(result.Image, result.Secrets)...), func(item ciout.Item) bool {
			return failOn == "" || severityAtOrAbove(item.Severity, failOn)
		})
	case sbom.CycloneDX, sbom.SPDX:
		report, _, err = sbom.Build(check.Report, format)
	}
	if err != nil {
		return err
	}
	switch {
	case format == "table":
		showImage(result, resolved, platform, output)
		showLicenses(licensed, output)
		showCrypto(crypto, output)
	case outputFile == "":
		output.Write(report)
	default:
		if err := os.WriteFile(outputFile, report, 0o644); err != nil {
			return err
		}
		// The summary still shows in the job's log.
		showImage(result, resolved, platform, output)
		showLicenses(licensed, output)
		showCrypto(crypto, output)
		fmt.Fprintf(output, "Wrote the %s report to %s\n", format, outputFile)
	}
	failed := failOn != "" && atOrAbove(counted, failOn)
	for _, secret := range result.Secrets {
		failed = failed || (failOn != "" && severityAtOrAbove(secret.Severity, failOn))
	}
	licenseFailed := false
	if failOnLicense != "" {
		for _, l := range licensed.Flagged {
			licenseFailed = licenseFailed || licenses.AtLeast(l.Kind, failOnLicense)
		}
		for _, l := range licensed.Weak {
			licenseFailed = licenseFailed || licenses.AtLeast(l.Kind, failOnLicense)
		}
	}
	failed = failed || licenseFailed
	quantumFailed := failOnQuantum && crypto != nil && !crypto.postQuantum()
	if quantumFailed {
		fmt.Fprintln(diagnostics, "Failed --fail-on-quantum: "+strings.TrimPrefix(crypto.line(), "Post-quantum: "))
	}
	failed = failed || quantumFailed
	signatureFailed := signatureFailure(signature, failOnUnsigned, signedBy)
	if signatureFailed != "" {
		fmt.Fprintln(diagnostics, "Failed "+signatureFailed)
		failed = true
	}
	if summaryFile != "" {
		facts := []string{}
		if result.OS != "" {
			facts = append(facts, fmt.Sprintf("%s, %d packages, %d libraries", result.OS, result.Packages, result.Libraries))
		} else {
			facts = append(facts, fmt.Sprintf("%d libraries", result.Libraries))
		}
		if result.Lifecycle != nil {
			facts = append(facts, "Release support: "+result.Lifecycle.Note)
		}
		if resolved.Digest != "" {
			facts = append(facts, fmt.Sprintf("Digest %s (%s)", resolved.Digest, platform))
		}
		facts = append(facts, fmt.Sprintf("%d fixed by a newer image, %d known to be exploited", result.Fixable, result.Exploited))
		if ignoreUnfixed {
			facts = append(facts, "Counting only what an update fixes or attackers are known to use (--ignore-unfixed)")
		}
		if len(result.Secrets) > 0 {
			facts = append(facts, fmt.Sprintf("%d %s left in the image's files", len(result.Secrets), pluralWord(len(result.Secrets), "secret", "secrets")))
		}
		if licensed.Libraries > 0 {
			fact := "Library licences: " + licensed.Counts.Summary()
			for _, l := range licensed.Flagged {
				fact += fmt.Sprintf("; %s %s (%s)", l.Name, l.Version, l.License)
			}
			if licenseFailed {
				fact += fmt.Sprintf(" — failed --fail-on-license %s", failOnLicense)
			}
			facts = append(facts, fact)
		}
		if signature != nil {
			fact := "Signature: " + strings.Join(signature.Lines(), "; ")
			if signatureFailed != "" {
				fact += " — failed " + signatureFailed
			}
			facts = append(facts, fact)
		}
		if crypto != nil {
			fact := crypto.line()
			if quantumFailed {
				fact += " — failed --fail-on-quantum"
			}
			facts = append(facts, fact)
		}
		items := append(ciout.SecretItems(result.Image, result.Secrets), ciout.ImageItems(result.Image, listed)...)
		for index := range items {
			// The heading names the image; the rows needn't.
			items[index].Title = strings.TrimSuffix(items[index].Title, " in "+result.Image)
		}
		report := ""
		if outputFile != "" && format != "table" {
			report = outputFile
		}
		if err := ciout.AppendSummary(summaryFile, ciout.Summary{Heading: "image " + result.Image, Facts: facts, FailOn: failOn, Failed: failed,
			Items: items, Notes: result.Notes, Report: report}); err != nil {
			return fmt.Errorf("--summary: %w", err)
		}
	}
	if failed {
		return errFindings
	}
	return nil
}

// signatureFailure says what of --fail-on-unsigned and --signed-by an
// image's signature fails, or "". Only a verified signature passes: anyone
// who can push an image can put one beside it that proves nothing.
func signatureFailure(signature *signatures.Result, failOnUnsigned bool, signedBy []string) string {
	if signature == nil {
		return ""
	}
	if len(signedBy) > 0 && !slices.ContainsFunc(signedBy, signature.SignedBy) {
		return "--signed-by: no verified signature by " + strings.Join(signedBy, " or ")
	}
	if failOnUnsigned && signature.State != signatures.Verified {
		return "--fail-on-unsigned: no verified signature"
	}
	return ""
}

// environmentCredentials is the registry login from the environment: a CI
// job's secrets, for example. DEACONGUARD_REGISTRY limits it to one
// registry, so a login for the job's own registry never reaches another,
// such as Docker Hub for a base image.
func environmentCredentials() (func(string) (images.Credentials, bool), error) {
	only := ""
	if name := os.Getenv("DEACONGUARD_REGISTRY"); name != "" {
		host, err := images.RegistryHost(name)
		if err != nil {
			return nil, fmt.Errorf("DEACONGUARD_REGISTRY: %w", err)
		}
		only = host
	}
	user, password := os.Getenv("DEACONGUARD_REGISTRY_USERNAME"), os.Getenv("DEACONGUARD_REGISTRY_PASSWORD")
	return func(registry string) (images.Credentials, bool) {
		if user == "" || (only != "" && registry != only) {
			return images.Credentials{}, false
		}
		return images.Credentials{Username: user, Password: password}, true
	}, nil
}

// secretList is every secret for --format json, masked.
func secretList(list []checks.Finding) []map[string]any {
	result := make([]map[string]any, 0, len(list))
	for _, f := range list {
		result = append(result, map[string]any{"id": f.Rule, "severity": f.Severity, "kind": f.Summary, "file": f.Package,
			"line": f.Version, "masked": f.Evidence, "detail": f.Detail})
	}
	return result
}

// vulnerabilityList is every vulnerability for --format json.
func vulnerabilityList(list []scan.Vulnerability) []map[string]any {
	result := make([]map[string]any, 0, len(list))
	for _, v := range list {
		result = append(result, map[string]any{"id": v.Rule, "severity": v.Severity, "title": v.Title, "detail": v.Detail,
			"fixable": v.Fixable, "known_exploited": v.Exploited})
	}
	return result
}

var severityOrder = []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}

// severityAtOrAbove reports whether severity is level or worse.
func severityAtOrAbove(severity, level string) bool {
	return slices.Index(severityOrder, strings.ToUpper(severity)) >= slices.Index(severityOrder, level)
}

// atOrAbove reports whether counts has a vulnerability at level or worse.
func atOrAbove(counts map[string]int, level string) bool {
	for _, name := range severityOrder {
		if severityAtOrAbove(name, level) && counts[name] > 0 {
			return true
		}
	}
	return false
}

func showImage(result checks.ContainerResult, resolved images.Resolved, platform string, output io.Writer) {
	fmt.Fprintf(output, "Image: %s\n", result.Image)
	if resolved.Digest != "" {
		fmt.Fprintf(output, "Digest: %s (%s)\n", resolved.Digest, platform)
	}
	if result.Signature != nil {
		for _, line := range result.Signature.Lines() {
			fmt.Fprintf(output, "Signature: %s\n", line)
		}
	}
	if result.OS != "" {
		fmt.Fprintf(output, "OS: %s, %d packages\n", result.OS, result.Packages)
		if result.Lifecycle != nil {
			fmt.Fprintf(output, "Release support: %s\n", result.Lifecycle.Note)
		}
	}
	if result.Error != "" {
		fmt.Fprintf(output, "Packages: %s\n", result.Error)
	}
	fmt.Fprintf(output, "Libraries: %d\n", result.Libraries)
	total := 0
	var counts []string
	for _, severity := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
		if count := result.Severity[severity]; count > 0 {
			total += count
			counts = append(counts, fmt.Sprintf("%d %s", count, strings.ToLower(severity)))
		}
	}
	fmt.Fprintf(output, "Vulnerabilities: %d", total)
	if len(counts) > 0 {
		fmt.Fprintf(output, " (%s)", strings.Join(counts, ", "))
	}
	fmt.Fprintf(output, "; %d fixed by a newer image, %d known to be exploited\n", result.Fixable, result.Exploited)
	for _, note := range result.Notes {
		fmt.Fprintf(output, "Note: %s\n", note)
	}
	for _, finding := range result.Findings {
		title := strings.TrimPrefix(finding.Title, result.Name+": ")
		fmt.Fprintf(output, "  %-8s %s · %s\n", finding.Severity, title, finding.Detail)
	}
	if len(result.Secrets) == 0 {
		fmt.Fprintln(output, "Secrets: none found")
		return
	}
	fmt.Fprintf(output, "Secrets: %d left in the image's files (shown masked)\n", len(result.Secrets))
	for _, finding := range result.Secrets {
		title := strings.TrimPrefix(finding.Title, result.Name+": ")
		fmt.Fprintf(output, "  %-8s %s (%s) · %s\n", finding.Severity, title, finding.Evidence, finding.Detail)
	}
}

// licenseReview is what the libraries' licences are: how many of each kind,
// and which ask the most of the software that uses them.
type licenseReview struct {
	Libraries int            `json:"libraries"`
	Counts    licenses.Count `json:"counts"`
	// Flagged are the libraries under strong or network copyleft, or a
	// licence that isn't open source; Weak those under weak copyleft.
	Flagged []licensedLibrary `json:"flagged"`
	Weak    []licensedLibrary `json:"weak_copyleft"`
}

type licensedLibrary struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	License   string `json:"license"`
	Kind      string `json:"kind"`
}

func reviewLicenses(found *libraries.Result) licenseReview {
	review := licenseReview{Counts: licenses.Count{}, Flagged: []licensedLibrary{}, Weak: []licensedLibrary{}}
	if found == nil {
		return review
	}
	for _, l := range found.Libraries {
		kind := licenses.Classify(l.License)
		review.Libraries++
		review.Counts[kind]++
		entry := licensedLibrary{Ecosystem: l.Ecosystem, Name: l.Name, Version: l.Version, License: l.License, Kind: kind}
		switch kind {
		case licenses.StrongCopyleft, licenses.NetworkCopyleft, licenses.NotOpenSource:
			review.Flagged = append(review.Flagged, entry)
		case licenses.WeakCopyleft:
			review.Weak = append(review.Weak, entry)
		}
	}
	return review
}

func showLicenses(review licenseReview, output io.Writer) {
	if review.Libraries == 0 {
		return
	}
	fmt.Fprintf(output, "Library licences: %s\n", review.Counts.Summary())
	for _, l := range review.Flagged {
		fmt.Fprintf(output, "  %-16s %s %s (%s) · %s\n", strings.ReplaceAll(l.Kind, "-", " "), l.Name, l.Version, l.License, licenses.Describe(l.Kind))
	}
}
