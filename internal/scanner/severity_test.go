package scanner

import (
	"context"
	"encoding/json"
	"testing"

	"deaconguard/internal/advisory"
	"deaconguard/internal/osv"
)

func fakeRecords(t *testing.T, asked *[]string) func(context.Context, []string) (map[string]osv.Vulnerability, error) {
	t.Helper()
	var high osv.Vulnerability
	if err := json.Unmarshal([]byte(`{"id":"CVE-2026-0001","summary":"from OSV","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}`), &high); err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, ids []string) (map[string]osv.Vulnerability, error) {
		*asked = append(*asked, ids...)
		return map[string]osv.Vulnerability{"CVE-2026-0001": high, "CVE-2026-0002": high}, nil
	}
}

func TestCVSSSeveritiesUnratedOnly(t *testing.T) {
	var asked []string
	saved := osvRecords
	osvRecords = fakeRecords(t, &asked)
	defer func() { osvRecords = saved }()
	findings := []advisory.Finding{
		{ID: "CVE-2026-0001", Package: "a", Severity: "UNKNOWN", Title: "Debian text"},
		{ID: "CVE-2026-0001", Package: "b", Severity: "UNKNOWN", Title: "Debian text"},
		{ID: "CVE-2026-0002", Package: "c", Severity: "LOW", Title: "Debian text"},
		{ID: "CVE-2026-0003", Package: "d", Severity: "UNKNOWN"},
	}
	cvssSeverities(findings, "", true)
	if len(asked) != 2 || asked[0] != "CVE-2026-0001" || asked[1] != "CVE-2026-0003" {
		t.Fatalf("asked OSV for %v, want each unrated CVE once", asked)
	}
	for _, index := range []int{0, 1} {
		if f := findings[index]; f.Severity != "HIGH" || f.CVSSScore != 7.5 || f.Title != "Debian text" {
			t.Fatalf("finding %d = %+v, want HIGH 7.5 with its own title", index, f)
		}
	}
	if findings[2].Severity != "LOW" || findings[2].CVSSScore != 0 {
		t.Fatalf("the distribution's own rating was replaced: %+v", findings[2])
	}
	if findings[3].Severity != "UNKNOWN" {
		t.Fatalf("a CVE without an OSV record should stay UNKNOWN: %+v", findings[3])
	}
}

func TestCVSSSeveritiesAll(t *testing.T) {
	var asked []string
	saved := osvRecords
	osvRecords = fakeRecords(t, &asked)
	defer func() { osvRecords = saved }()
	findings := []advisory.Finding{{ID: "CVE-2026-0002", Severity: "LOW", Title: "secdb"}}
	cvssSeverities(findings, "", false)
	if f := findings[0]; f.Severity != "HIGH" || f.Title != "from OSV" {
		t.Fatalf("Alpine finding = %+v, want HIGH with OSV's summary", f)
	}
}

func TestCVSSSeveritiesDistributionCopyFirst(t *testing.T) {
	var asked []string
	base := fakeRecords(t, &asked)
	saved := osvRecords
	osvRecords = func(ctx context.Context, ids []string) (map[string]osv.Vulnerability, error) {
		records, _ := base(ctx, ids)
		if record, ok := records["CVE-2026-0001"]; ok {
			records["DEBIAN-CVE-2026-0003"] = record
		}
		return records, nil
	}
	defer func() { osvRecords = saved }()
	findings := []advisory.Finding{
		{ID: "CVE-2026-0003", Severity: "UNKNOWN"},
		{ID: "CVE-2026-0001", Severity: "UNKNOWN"},
	}
	cvssSeverities(findings, "DEBIAN-", true)
	want := []string{"DEBIAN-CVE-2026-0003", "DEBIAN-CVE-2026-0001", "CVE-2026-0001"}
	if len(asked) != len(want) {
		t.Fatalf("asked %v, want %v", asked, want)
	}
	for index := range want {
		if asked[index] != want[index] {
			t.Fatalf("asked %v, want %v", asked, want)
		}
	}
	for _, f := range findings {
		if f.Severity != "HIGH" {
			t.Fatalf("finding %+v, want HIGH from Debian's copy or the plain record", f)
		}
	}
}
