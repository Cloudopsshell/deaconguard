package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"deaconguard/internal/iac"
	"deaconguard/internal/secrets"
)

const secretsUsage = "usage: deaconguard secrets scan PATH... [--fail-on critical|high|medium|low] [--skip RULE,...] [--format table|json|sarif|junit] [--output FILE] [--summary FILE]\n" +
	"       deaconguard secrets rules"

// maxSecretScanFiles bounds the files one `secrets scan` reads.
const maxSecretScanFiles = 200000

// runSecrets handles `deaconguard secrets scan`: it reads a project's files
// for passwords, keys and tokens, before they are built into an image or
// pushed. Secrets are reported masked, never in full.
func runSecrets(arguments []string, output, diagnostics io.Writer) error {
	if len(arguments) == 1 && arguments[0] == "rules" {
		for _, rule := range secrets.Rules() {
			fmt.Fprintf(output, "%-11s %-8s %s\n", rule.ID, rule.Severity, rule.Kind)
		}
		return nil
	}
	if len(arguments) == 0 || arguments[0] != "scan" {
		return errors.New(secretsUsage)
	}
	var paths []string
	failOn, format, outputFile, summaryFile := "", "table", "", ""
	skip := map[string]bool{}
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
		case strings.HasPrefix(argument, "--fail-on"):
			v, err := value()
			if err != nil {
				return err
			}
			failOn = strings.ToUpper(v)
			if !slices.Contains(severityOrder, failOn) {
				return errors.New("--fail-on is critical, high, medium or low")
			}
		case strings.HasPrefix(argument, "--format"):
			v, err := value()
			if err != nil {
				return err
			}
			if !slices.Contains(configFormats, v) {
				return fmt.Errorf("--format is one of %s", strings.Join(configFormats, ", "))
			}
			format = v
		case strings.HasPrefix(argument, "--output") || argument == "-o":
			v, err := value()
			if err != nil {
				return err
			}
			outputFile = v
		case argument == "--json":
			format = "json"
		case strings.HasPrefix(argument, "--summary"):
			v, err := value()
			if err != nil {
				return err
			}
			summaryFile = v
		case strings.HasPrefix(argument, "--skip"):
			v, err := value()
			if err != nil {
				return err
			}
			for _, id := range strings.Split(v, ",") {
				if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
					skip[id] = true
				}
			}
		case strings.HasPrefix(argument, "-"):
			return errors.New(secretsUsage)
		default:
			paths = append(paths, argument)
		}
	}
	if len(paths) == 0 {
		return errors.New(secretsUsage)
	}
	found, files, notes, err := scanSecretFiles(paths)
	if err != nil {
		return err
	}
	findings := make([]iac.Finding, 0, len(found))
	for _, f := range found {
		rule, _ := secrets.RuleByID(f.Rule)
		findings = append(findings, iac.Finding{Rule: f.Rule, Severity: f.Severity, Title: fmt.Sprintf("%s (%s)", f.Kind, f.Masked),
			Detail: rule.Fix, File: f.Path, Line: f.Line})
	}
	findings = skipRules(findings, skip)
	document := map[string]any{"files": files, "findings": findings, "notes": notes}
	return writeFindings(findingsReport{
		findings: findings, notes: notes, document: document, suite: strings.Join(paths, " "),
		summary:  fmt.Sprintf("Read %d %s", files, pluralWord(files, "file", "files")),
		withLine: true, summaryFile: summaryFile, heading: "Secrets in " + strings.Join(paths, ", "),
	}, format, outputFile, failOn, output, diagnostics)
}

// scanSecretFiles reads the text files under paths, skipping the folders
// secrets.Wanted leaves out (.git, node_modules, vendor, tests and the like),
// and never following a symbolic link.
func scanSecretFiles(paths []string) ([]secrets.Finding, int, []string, error) {
	var found secrets.Collector
	var notes []string
	stopped := false
	for _, root := range paths {
		info, err := os.Lstat(root)
		if err != nil {
			return nil, 0, nil, err
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() && info.Size() <= secrets.MaxFileBytes {
				if data, err := os.ReadFile(root); err == nil {
					found.Add(filepath.ToSlash(root), data, 0)
				}
			}
			continue
		}
		err = filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			name := filepath.ToSlash(full)
			if entry.IsDir() {
				if full != root && secrets.SkipDir(name, entry.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			if found.Files >= maxSecretScanFiles {
				stopped = true
				return filepath.SkipAll
			}
			info, err := entry.Info()
			if err != nil || !secrets.Wanted(name, info.Size()) {
				return nil
			}
			data, err := os.ReadFile(full)
			if err != nil {
				return nil
			}
			found.Add(name, data, 0)
			return nil
		})
		if err != nil {
			return nil, 0, nil, err
		}
	}
	if stopped {
		notes = append(notes, fmt.Sprintf("Stopped after %d files; the rest weren't read.", maxSecretScanFiles))
	}
	if found.Dropped > 0 {
		notes = append(notes, fmt.Sprintf("%d more secrets were found but not listed.", found.Dropped))
	}
	secrets.Sort(found.Findings)
	return found.Findings, found.Files, notes, nil
}
