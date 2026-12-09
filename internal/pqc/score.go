package pqc

// Readiness states of a Score.
const (
	Ready    = "ready"
	Partly   = "partly"
	NotReady = "not_ready"
	// Nothing means the machine has no SSH server and no OpenSSL to judge.
	Nothing = "nothing"
)

// Score is a machine's quantum readiness: of the key exchanges it offers
// (its SSH server and its OpenSSL), how many are post-quantum, and how many
// keys and certificates it has that a quantum computer would break later.
type Score struct {
	Ready        int    `json:"ready"`
	Total        int    `json:"total"`
	Keys         int    `json:"keys"`
	Certificates int    `json:"certificates"`
	State        string `json:"state"`
	// Percent is Ready out of Total, 0 to 100.
	Percent int `json:"percent"`
}

// Measured is what the quantum readiness check found on a machine.
type Measured struct {
	SSHServer bool
	// SSHKnown is whether the SSH server's key exchange list could be read.
	SSHKnown       bool
	SSHPostQuantum bool
	OpenSSL        bool
	OpenSSLMLKEM   bool
	Keys           int
	Certificates   int
}

// ScoreOf counts each key exchange the machine offers once: an SSH server
// whose methods are known, and OpenSSL. An SSH server whose methods
// couldn't be read is left out rather than guessed.
func ScoreOf(m Measured) Score {
	s := Score{Keys: m.Keys, Certificates: m.Certificates}
	if m.SSHServer && m.SSHKnown {
		s.Total++
		if m.SSHPostQuantum {
			s.Ready++
		}
	}
	if m.OpenSSL {
		s.Total++
		if m.OpenSSLMLKEM {
			s.Ready++
		}
	}
	s.finish()
	return s
}

func (s *Score) finish() {
	switch {
	case s.Total == 0:
		s.State, s.Percent = Nothing, 0
		return
	case s.Ready == s.Total:
		s.State = Ready
	case s.Ready == 0:
		s.State = NotReady
	default:
		s.State = Partly
	}
	s.Percent = s.Ready * 100 / s.Total
}

// Combined adds up machines' scores, such as a cluster's nodes. Its
// Ready and Total count key exchanges across all of them.
func Combined(scores []Score) Score {
	var s Score
	for _, one := range scores {
		s.Ready += one.Ready
		s.Total += one.Total
		s.Keys += one.Keys
		s.Certificates += one.Certificates
	}
	s.finish()
	return s
}
