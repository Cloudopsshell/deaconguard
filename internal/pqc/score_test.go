package pqc

import "testing"

func TestScoreOf(t *testing.T) {
	for _, test := range []struct {
		name         string
		in           Measured
		ready, total int
		state        string
		percent      int
	}{
		{"both post-quantum", Measured{SSHServer: true, SSHKnown: true, SSHPostQuantum: true, OpenSSL: true, OpenSSLMLKEM: true}, 2, 2, Ready, 100},
		{"SSH only", Measured{SSHServer: true, SSHKnown: true, SSHPostQuantum: true, OpenSSL: true}, 1, 2, Partly, 50},
		{"neither", Measured{SSHServer: true, SSHKnown: true, OpenSSL: true}, 0, 2, NotReady, 0},
		{"no SSH server", Measured{OpenSSL: true, OpenSSLMLKEM: true}, 1, 1, Ready, 100},
		{"SSH methods unknown", Measured{SSHServer: true, OpenSSL: true}, 0, 1, NotReady, 0},
		{"nothing to judge", Measured{}, 0, 0, Nothing, 0},
	} {
		got := ScoreOf(test.in)
		if got.Ready != test.ready || got.Total != test.total || got.State != test.state || got.Percent != test.percent {
			t.Errorf("%s: got %+v", test.name, got)
		}
	}
}

func TestCombined(t *testing.T) {
	got := Combined([]Score{
		ScoreOf(Measured{SSHServer: true, SSHKnown: true, SSHPostQuantum: true, OpenSSL: true, Keys: 3, Certificates: 1}),
		ScoreOf(Measured{OpenSSL: true, OpenSSLMLKEM: true, Keys: 2}),
		ScoreOf(Measured{}),
	})
	if got.Ready != 2 || got.Total != 3 || got.State != Partly || got.Percent != 66 || got.Keys != 5 || got.Certificates != 1 {
		t.Errorf("got %+v", got)
	}
	if empty := Combined(nil); empty.State != Nothing {
		t.Errorf("no machines: got %+v", empty)
	}
}
