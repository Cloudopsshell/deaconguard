package netscan

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"deaconguard/internal/iac"
	"deaconguard/internal/pqc"
)

// SSHInfo is what an SSH server offers before anyone logs in.
type SSHInfo struct {
	Target      string   `json:"target"`
	Banner      string   `json:"banner"`
	Kex         []string `json:"kex"`
	HostKeys    []string `json:"host_keys"`
	PostQuantum []string `json:"post_quantum,omitempty"`
}

// CheckSSH reads the key exchange methods an SSH server offers, sending
// only a banner, and reports a server that offers no post-quantum one.
func CheckSSH(ctx context.Context, target string, timeout time.Duration) (SSHInfo, []iac.Finding, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return SSHInfo{}, nil, fmt.Errorf("%s: %w", target, err)
	}
	defer conn.Close()
	init, err := pqc.ReadKexInit(conn, conn.SetDeadline, max(timeout, 5*time.Second))
	if err != nil {
		return SSHInfo{}, nil, fmt.Errorf("%s: %w", target, err)
	}
	info := SSHInfo{Target: target, Banner: printable(init.Banner), Kex: init.Kex, HostKeys: init.HostKeys, PostQuantum: pqc.HybridSSH(init.Kex)}
	if len(info.PostQuantum) > 0 {
		return info, nil, nil
	}
	version, known := pqc.OpenSSHVersion(init.Banner)
	detail := "SSH sessions recorded today could be decrypted once a large quantum computer exists. " + pqc.SSHAdvice(version, known)
	return info, []iac.Finding{finding("DG-SSH-001", target, fmt.Sprintf("%s: the SSH server offers no post-quantum key exchange (%s)", target, strings.TrimPrefix(info.Banner, "SSH-2.0-")), detail)}, nil
}
