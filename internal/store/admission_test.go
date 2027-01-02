package store

import (
	"testing"
	"time"

	"deaconguard/internal/admission"
)

func TestAdmissionDecisionsAreKeptAndCounted(t *testing.T) {
	withTempDataDir(t)
	_, secret, _ := CreateEnrollmentToken("https://server:8444", "admin", TokenOptions{Reusable: true})
	cluster, _, _ := enrollWith(t, secret, "prod", KindCluster)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	if _, _, found, err := Admission(cluster.ID, 10, now); found || err != nil {
		t.Fatalf("a cluster whose webhook never reported: %v %v", found, err)
	}
	decisions := []admission.Decision{
		{At: now.Add(-30 * time.Hour), Mode: "block", Outcome: "denied", Kind: "Deployment", Namespace: "shop", Name: "old", Reasons: []string{"a"}},
		{At: now.Add(-time.Hour), Mode: "block", Outcome: "denied", Kind: "Deployment", Namespace: "shop", Name: "web", Reasons: []string{"b"}, Repeats: 2, Images: []string{"nginx:1.25"}},
		{At: now.Add(-time.Minute), Mode: "block", Outcome: "warned", Kind: "Deployment", Namespace: "shop", Name: "api", Reasons: []string{"c"}},
		{At: now, Mode: "block", Outcome: "denied", Kind: "Deployment", Namespace: "shop", Name: "web", Reasons: []string{"b"}, DryRun: true},
	}
	if err := SaveAdmissionReport(cluster.ID, "block", decisions, now); err != nil {
		t.Fatal(err)
	}
	status, list, found, err := Admission(cluster.ID, 2, now)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	// Dry runs aren't counted; repeats are.
	if status.Mode != "block" || status.Denied24h != 3 || status.Warned24h != 1 || status.Denied7d != 4 || status.Warned7d != 1 {
		t.Fatalf("%+v", status)
	}
	if len(list) != 2 || !list[0].DryRun || list[1].Name != "api" || list[0].Reasons[0] != "b" {
		t.Fatalf("%+v", list)
	}
	_, all, _, _ := Admission(cluster.ID, 10, now)
	if len(all) != 4 || all[2].Images[0] != "nginx:1.25" || all[2].Repeats != 2 {
		t.Fatalf("%+v", all)
	}
	// Removing the cluster removes its decisions.
	if _, err := RemoveHost(cluster.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := Admission(cluster.ID, 10, now); found {
		t.Fatal("a removed cluster's admission status is kept")
	}
}
