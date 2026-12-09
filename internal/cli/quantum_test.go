package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"deaconguard/internal/iac"
)

func TestImageCryptoPostQuantum(t *testing.T) {
	for _, test := range []struct {
		name     string
		packages []inventoryPackage
		want     bool
	}{
		{"OpenSSL 3.5 and OpenSSH 9.9", []inventoryPackage{{"libssl3t64", "3.5.1-1"}, {"openssh-server", "1:9.9p1-1"}}, true},
		{"OpenSSL 3.0", []inventoryPackage{{"libssl3t64", "3.0.13-0ubuntu3"}}, false},
		{"OpenSSH 9.6 has sntrup761", []inventoryPackage{{"libssl3", "3.5.0-r0"}, {"openssh-client", "1:9.6p1-3"}}, true},
		{"OpenSSH 8.4 has none", []inventoryPackage{{"openssh-client", "1:8.4p1-5"}}, false},
	} {
		crypto := cryptoFromPackages(test.packages)
		if crypto == nil {
			t.Fatalf("%s: nothing read", test.name)
		}
		if got := crypto.postQuantum(); got != test.want {
			t.Errorf("%s: postQuantum %v, want %v (%s)", test.name, got, test.want, crypto.line())
		}
	}
	if cryptoFromPackages([]inventoryPackage{{"busybox", "1.36.1-r28"}}) != nil {
		t.Error("an image without OpenSSL or OpenSSH has nothing to judge")
	}
}

func TestFailOnQuantum(t *testing.T) {
	findings := []iac.Finding{
		{Rule: "DG-TLS-012", Severity: "LOW", Title: "shop:443: no post-quantum key exchange"},
		{Rule: "DG-TLS-005", Severity: "LOW", Title: "shop:443: something else"},
	}
	var output, diagnostics bytes.Buffer
	// Without the flag, low findings don't fail a --fail-on high run.
	if err := writeFindings(findingsReport{findings: findings, summary: "Checked TLS on 1 of 1"}, "table", "", "HIGH", &output, &diagnostics); err != nil {
		t.Fatalf("without --fail-on-quantum: %v", err)
	}
	err := writeFindings(findingsReport{findings: findings, summary: "Checked TLS on 1 of 1", failQuantum: true}, "table", "", "HIGH", &output, &diagnostics)
	if !errors.Is(err, errFindings) {
		t.Fatalf("with --fail-on-quantum: got %v", err)
	}
	if !strings.Contains(diagnostics.String(), "Failed --fail-on-quantum: 1 service offers no post-quantum key exchange") {
		t.Errorf("diagnostics: %s", diagnostics.String())
	}
	// Nothing missing: no failure.
	if err := writeFindings(findingsReport{findings: findings[1:], failQuantum: true}, "table", "", "", &output, &diagnostics); err != nil {
		t.Errorf("no quantum findings: %v", err)
	}
	if err := runNet([]string{"scan", "10.0.0.1", "--fail-on-quantum"}, &output, &diagnostics); err == nil || !strings.Contains(err.Error(), "--tls") {
		t.Errorf("net scan --fail-on-quantum without --tls: %v", err)
	}
}
