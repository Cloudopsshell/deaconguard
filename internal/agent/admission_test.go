package agent

import (
	"testing"
	"time"

	"deaconguard/internal/admission"
)

func TestAdmissionStateAsksCountsAndForgets(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	state := newAdmissionState(func() time.Time { return now })
	if _, found := state.Lookup("nginx:1.25"); found {
		t.Fatal("a verdict before the server gave one")
	}
	denied := admission.Decision{Outcome: admission.OutcomeDenied, Kind: "Deployment", Namespace: "shop", Name: "web", Reasons: []string{"x"}}
	state.record(denied)
	// Flux retries: counted, not sent again within the hour.
	state.record(denied)
	state.record(denied)
	dry := denied
	dry.DryRun = true
	state.record(dry)
	select {
	case <-state.denied:
	default:
		t.Fatal("a refusal didn't hurry the report")
	}
	decisions, images := state.take()
	if len(decisions) != 2 || decisions[1].DryRun != true || len(images) != 1 || images[0] != "nginx:1.25" {
		t.Fatalf("take: %+v %v", decisions, images)
	}
	state.learn(images, map[string]admission.Verdict{"nginx:1.25": {Exploited: 2}})
	if verdict, found := state.Lookup("nginx:1.25"); !found || verdict.Exploited != 2 {
		t.Fatalf("learned: %+v %v", verdict, found)
	}
	if _, asked := state.take(); len(asked) != 0 {
		t.Fatalf("a fresh verdict was asked again: %v", asked)
	}
	// After an hour the same refusal is sent again, with its repeats.
	now = now.Add(61 * time.Minute)
	state.record(denied)
	if decisions, _ := state.take(); len(decisions) != 1 || decisions[0].Repeats != 2 {
		t.Fatalf("after an hour: %+v", decisions)
	}
	// A stale verdict is used while it's asked again, and dropped after a day.
	if _, found := state.Lookup("nginx:1.25"); !found {
		t.Fatal("a verdict an hour old was dropped")
	}
	if _, asked := state.take(); len(asked) != 1 {
		t.Fatalf("a stale verdict wasn't asked again: %v", asked)
	}
	now = now.Add(24 * time.Hour)
	if _, found := state.Lookup("nginx:1.25"); found {
		t.Fatal("a verdict a day old was used")
	}
	// What couldn't be sent is sent next time.
	state.giveBack([]admission.Decision{denied}, []string{"shop:2"})
	if decisions, images := state.take(); len(decisions) != 1 || len(images) != 2 {
		t.Fatalf("given back: %+v %v", decisions, images)
	}
}
