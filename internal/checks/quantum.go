package checks

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"deaconguard/internal/netscan"
	"deaconguard/internal/pqc"
)

// Quantum is the quantum readiness check: whether the machine's SSH server
// and OpenSSL offer a post-quantum key exchange, and an inventory of the
// keys and certificates a quantum computer would break, for planning.
const Quantum = "quantum"

const quantumTimeout = time.Minute

const (
	quantumVersionsCommand = `ssh -V 2>&1; echo '==> openssl <=='; openssl version 2>/dev/null; true`
	// sshd -T prints the settings sshd really uses; it needs root.
	quantumSSHDCommand = `PATH="$PATH:/usr/sbin:/sbin"; command -v sshd >/dev/null 2>&1 || { echo NO_SSHD; exit 0; }; sshd -T 2>/dev/null | grep -iE '^kexalgorithms '; true`
	quantumHostKeys    = `for f in /etc/ssh/ssh_host_*_key.pub; do [ -r "$f" ] && printf '%s %s\n' "$f" "$(cut -d' ' -f1 "$f")"; done; true`
	// Only certificate blocks are printed, never a key that shares the file.
	quantumCertificates = `for d in /etc/letsencrypt/live /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/ssl/private /etc/pki/tls/certs /etc/pki/tls/private /etc/postfix /etc/dovecot /etc/kubernetes/pki /var/lib/rancher/k3s/server/tls /etc/ssl/localcerts; do ` +
		`[ -d "$d" ] && find "$d" -maxdepth 5 \( -type f -o -type l \) \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) 2>/dev/null; done | sort -u | head -n 300 | ` +
		`while IFS= read -r f; do printf '==> %s <==\n' "$f"; sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$f" 2>/dev/null | head -c 262144; done; true`
)

// Crypto is what the quantum readiness check read.
type Crypto struct {
	OpenSSL      string `json:"openssl,omitempty"`
	OpenSSLMLKEM bool   `json:"openssl_ml_kem"`
	OpenSSH      string `json:"openssh,omitempty"`
	SSHServer    bool   `json:"ssh_server"`
	// SSHKex is the SSH server's key exchange list, read with sshd -T or
	// from its configuration (SSHKexSource), and SSHPostQuantum the
	// post-quantum methods in it.
	SSHKex         []string            `json:"ssh_kex,omitempty"`
	SSHKexSource   string              `json:"ssh_kex_source,omitempty"`
	SSHPostQuantum []string            `json:"ssh_post_quantum,omitempty"`
	HostKeys       []CryptoKey         `json:"host_keys,omitempty"`
	Certificates   []CryptoCertificate `json:"certificates,omitempty"`
}

// CryptoKey is an SSH host key: its file and type, such as ssh-ed25519.
type CryptoKey struct {
	Path      string `json:"path"`
	Algorithm string `json:"algorithm"`
}

// CryptoCertificate is a certificate found in a server's configuration.
type CryptoCertificate struct {
	Path      string    `json:"path"`
	Subject   string    `json:"subject"`
	Key       string    `json:"key"`
	Signature string    `json:"signature"`
	NotAfter  time.Time `json:"not_after"`
	CA        bool      `json:"ca,omitempty"`
}

func runQuantum(executor *Executor) Result {
	var result Result
	crypto := &Crypto{}
	partial := false

	output, _, _ := executor.Run(quantumVersionsCommand, 64<<10, quantumTimeout)
	sshText, sslText, _ := strings.Cut(string(output), "==> openssl <==")
	ssh, sshKnown := pqc.OpenSSHVersion(sshText)
	if sshKnown {
		crypto.OpenSSH = ssh.String()
	}
	if ssl, ok := pqc.OpenSSLVersion(sslText); ok {
		crypto.OpenSSL, crypto.OpenSSLMLKEM = ssl.String(), pqc.OpenSSLHasMLKEM(ssl)
	} else if ssl, ok := pqc.OpenSSLVersion(sshText); ok {
		// ssh -V names the OpenSSL it was built with when the command is missing.
		crypto.OpenSSL, crypto.OpenSSLMLKEM = ssl.String(), pqc.OpenSSLHasMLKEM(ssl)
	}

	// The SSH server's key exchange methods.
	sshd, _, privileged, err := executor.RunPrivileged(quantumSSHDCommand, 64<<10, quantumTimeout)
	result.Privileged = privileged
	switch {
	case err != nil:
		result.note("The SSH server's settings could not be read: %s", truncate(err.Error(), 160))
		partial = true
	case strings.Contains(string(sshd), "NO_SSHD"):
	default:
		crypto.SSHServer = true
		if _, value, found := strings.Cut(strings.TrimSpace(string(sshd)), " "); privileged && found && strings.TrimSpace(value) != "" {
			crypto.SSHKex, crypto.SSHKexSource = splitList(value), "sshd -T"
		} else if files, _, err := executor.Run(sshdConfigCommand, 1<<20, configTimeout); err == nil {
			crypto.SSHKex, crypto.SSHKexSource = configuredKex(effectiveSSHD(files)["kexalgorithms"], ssh, sshKnown), "the SSH configuration files"
			if !privileged {
				result.note("Without sudo, the SSH server's key exchange methods come from its configuration files and OpenSSH's defaults, not from sshd -T.")
				partial = true
			}
		}
	}
	if crypto.SSHServer && len(crypto.SSHKex) > 0 {
		crypto.SSHPostQuantum = pqc.HybridSSH(crypto.SSHKex)
		if len(crypto.SSHPostQuantum) == 0 {
			name := "OpenSSH"
			if sshKnown {
				name += " " + crypto.OpenSSH
			}
			result.add(Finding{
				Rule: "quantum.ssh-kex", Severity: "MEDIUM", Title: "The SSH server offers no post-quantum key exchange",
				Detail:   "SSH sessions recorded today could be decrypted once a large quantum computer exists, logins and commands included. " + pqc.SSHAdvice(ssh, sshKnown),
				Evidence: fmt.Sprintf("%s; KexAlgorithms %s (%s)", name, truncate(strings.Join(crypto.SSHKex, ","), 200), crypto.SSHKexSource),
			})
		}
	}

	if crypto.OpenSSL != "" && !crypto.OpenSSLMLKEM {
		result.add(Finding{
			Rule: "quantum.openssl", Severity: "LOW", Title: "OpenSSL has no post-quantum key exchange",
			Detail: fmt.Sprintf("OpenSSL %s has no ML-KEM, so web servers, mail servers and databases that use it can't offer the hybrid X25519MLKEM768 key exchange; traffic recorded today could be decrypted once a large quantum computer exists. "+
				"OpenSSL 3.5 adds it; Debian 13, Ubuntu 26.04 and Alpine 3.22 ship it or later. Until then, terminate TLS on a proxy or load balancer that offers it.", crypto.OpenSSL),
			Evidence: "OpenSSL " + crypto.OpenSSL,
		})
	}

	// Inventory: what a quantum computer would break, for planning.
	if keys, _, err := executor.Run(quantumHostKeys, 64<<10, quantumTimeout); err == nil {
		for _, line := range lines(keys) {
			if file, algorithm, found := strings.Cut(strings.TrimSpace(line), " "); found && algorithm != "" {
				crypto.HostKeys = append(crypto.HostKeys, CryptoKey{Path: file, Algorithm: algorithm})
			}
		}
	}
	if certificates, _, _, err := executor.RunPrivileged(quantumCertificates, 32<<20, quantumTimeout); err == nil {
		crypto.Certificates = parseCertificateFiles(certificates)
	} else {
		result.note("Certificates could not be listed: %s", truncate(err.Error(), 160))
		partial = true
	}
	if len(crypto.Certificates) > 0 || len(crypto.HostKeys) > 0 {
		result.note("Found %s and %s. RSA, ECDSA and Ed25519 would all fall to a large quantum computer, but no public certificate authority issues post-quantum certificates yet, so there is nothing to change now: they are listed so you know what to replace later.",
			plural(len(crypto.Certificates), "certificate", "certificates"), plural(len(crypto.HostKeys), "SSH host key", "SSH host keys"))
	}

	result.Crypto = crypto
	result = result.finish(partial)
	switch {
	case len(result.Findings) == 0 && crypto.SSHServer:
		result.Summary = "Post-quantum key exchange is on"
	case len(result.Findings) == 0:
		result.Summary = "No issues found"
	}
	return result
}

// configuredKex applies a KexAlgorithms setting to OpenSSH's default list:
// a plain list replaces it, +list appends, -list removes, ^list puts first.
func configuredKex(setting string, version pqc.Version, known bool) []string {
	var defaults []string
	if known {
		defaults = pqc.OpenSSHDefault(version)
	}
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return defaults
	}
	switch setting[0] {
	case '+':
		return append(defaults, splitList(setting[1:])...)
	case '^':
		return append(splitList(setting[1:]), defaults...)
	case '-':
		var kept []string
		for _, method := range defaults {
			removed := false
			for _, pattern := range splitList(setting[1:]) {
				removed = removed || wildcardMatch(pattern, method)
			}
			if !removed {
				kept = append(kept, method)
			}
		}
		return kept
	}
	return splitList(setting)
}

func splitList(value string) []string {
	var list []string
	for _, item := range strings.Split(strings.TrimSpace(value), ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}

// wildcardMatch matches OpenSSH's * and ? patterns.
func wildcardMatch(pattern, value string) bool {
	if pattern == "" {
		return value == ""
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(value); i++ {
			if wildcardMatch(pattern[1:], value[i:]) {
				return true
			}
		}
		return false
	case '?':
		return value != "" && wildcardMatch(pattern[1:], value[1:])
	}
	return value != "" && pattern[0] == value[0] && wildcardMatch(pattern[1:], value[1:])
}

// parseCertificateFiles reads the first certificate of each file the
// certificate command printed. A file of many certificates is a CA bundle,
// which is left out.
func parseCertificateFiles(output []byte) []CryptoCertificate {
	var found []CryptoCertificate
	seen := map[string]bool{}
	for _, part := range strings.Split(string(output), "==> ")[1:] {
		header, body, ok := strings.Cut(part, " <==\n")
		if !ok {
			continue
		}
		rest := []byte(body)
		var first *x509.Certificate
		count := 0
		for {
			block, next := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = next
			if block.Type != "CERTIFICATE" {
				continue
			}
			count++
			if first == nil {
				first, _ = x509.ParseCertificate(block.Bytes)
			}
		}
		if first == nil || count > 10 {
			continue
		}
		// The same certificate is often in several places, such as
		// Let's Encrypt's live and archive folders.
		key := string(first.Raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		subject := first.Subject.CommonName
		if subject == "" {
			subject = first.Subject.String()
		}
		found = append(found, CryptoCertificate{Path: header, Subject: subject, Key: netscan.CertificateKey(first),
			// A self-signed server certificate often says it is a CA too;
			// only one that issues others, such as a cluster's CA, is shown as one.
			Signature: first.SignatureAlgorithm.String(), NotAfter: first.NotAfter, CA: first.IsCA && strings.Contains(strings.ToLower(path.Base(header)), "ca")})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found
}
