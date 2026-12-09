// Package pqc knows which cryptography resists a quantum computer and which
// versions of OpenSSH and OpenSSL offer it. A large enough quantum computer
// would break RSA, elliptic curves and Diffie-Hellman; traffic recorded
// today could be decrypted then ("harvest now, decrypt later"). The fix
// available now is a hybrid key exchange, which mixes a post-quantum KEM
// (ML-KEM, or Streamlined NTRU Prime in OpenSSH) with X25519, so it is at
// least as strong as before.
package pqc

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SSH key exchange methods that resist a quantum computer.
const (
	SSHMLKEM       = "mlkem768x25519-sha256"
	SSHNTRU        = "sntrup761x25519-sha512"
	SSHNTRUOpenSSH = "sntrup761x25519-sha512@openssh.com"
)

// HybridSSH reports which of methods resist a quantum computer.
func HybridSSH(methods []string) []string {
	var found []string
	for _, method := range methods {
		switch strings.ToLower(strings.TrimSpace(method)) {
		case SSHMLKEM, SSHNTRU, SSHNTRUOpenSSH, "mlkem1024nistp384-sha384", "mlkem768nistp256-sha256":
			found = append(found, method)
		}
	}
	return found
}

// Version is a dotted version, such as OpenSSH 9.6 or OpenSSL 3.0.13.
type Version struct {
	Major, Minor, Patch int
}

func (v Version) String() string {
	if v.Patch > 0 {
		return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// AtLeast reports whether v is major.minor or later.
func (v Version) AtLeast(major, minor int) bool {
	return v.Major > major || (v.Major == major && v.Minor >= minor)
}

var (
	opensshPattern = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)
	opensslPattern = regexp.MustCompile(`OpenSSL (\d+)\.(\d+)(?:\.(\d+))?`)
	upstreamLead   = regexp.MustCompile(`^(?:\d+:)?(\d+)\.(\d+)(?:\.(\d+))?`)
)

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// OpenSSHVersion reads the version from `ssh -V` or an SSH banner, such as
// "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5".
func OpenSSHVersion(text string) (Version, bool) {
	m := opensshPattern.FindStringSubmatch(text)
	if m == nil {
		return Version{}, false
	}
	return Version{Major: atoi(m[1]), Minor: atoi(m[2])}, true
}

// OpenSSLVersion reads the version from `openssl version` or `ssh -V`,
// such as "OpenSSL 3.0.13 30 Jan 2024".
func OpenSSLVersion(text string) (Version, bool) {
	m := opensslPattern.FindStringSubmatch(text)
	if m == nil {
		return Version{}, false
	}
	return Version{Major: atoi(m[1]), Minor: atoi(m[2]), Patch: atoi(m[3])}, true
}

// PackageVersion reads the upstream version from a package's version, such
// as "3.0.13-0ubuntu3.5", "1:3.2.2-6.el9" or "3.5.9-r0".
func PackageVersion(version string) (Version, bool) {
	m := upstreamLead.FindStringSubmatch(version)
	if m == nil {
		return Version{}, false
	}
	return Version{Major: atoi(m[1]), Minor: atoi(m[2]), Patch: atoi(m[3])}, true
}

// OpenSSLPackages are the packages that hold the OpenSSL library.
var OpenSSLPackages = map[string]bool{
	"libssl3": true, "libssl3t64": true, "libssl1.1": true, "libssl1.0.2": true, "libssl1.0.0": true,
	"openssl-libs": true, "libopenssl3": true, "libopenssl1_1": true, "openssl": true,
}

// OpenSSHPackages are the packages that hold OpenSSH's server or client.
var OpenSSHPackages = map[string]bool{
	"openssh-server": true, "openssh-client": true, "openssh-clients": true, "openssh": true,
}

// OpenSSLHasMLKEM reports whether an OpenSSL version has ML-KEM built in
// (3.5 and later), so programs using it can offer X25519MLKEM768 in TLS.
func OpenSSLHasMLKEM(v Version) bool { return v.AtLeast(3, 5) }

// OpenSSHSupport says what an OpenSSH version offers: "mlkem" from 9.9,
// "ntru" from 8.5 (on by default from 9.0), "" before.
func OpenSSHSupport(v Version) string {
	switch {
	case v.AtLeast(9, 9):
		return "mlkem"
	case v.AtLeast(8, 5):
		return "ntru"
	}
	return ""
}

// OpenSSHDefault is OpenSSH's own key exchange list for a version, used
// when the configuration doesn't set one: only whether it holds a hybrid
// method matters here.
func OpenSSHDefault(v Version) []string {
	switch {
	case v.AtLeast(10, 0):
		return []string{SSHMLKEM, SSHNTRU, SSHNTRUOpenSSH, "curve25519-sha256"}
	case v.AtLeast(9, 9):
		return []string{SSHNTRU, SSHNTRUOpenSSH, SSHMLKEM, "curve25519-sha256"}
	case v.AtLeast(9, 0):
		return []string{SSHNTRUOpenSSH, "curve25519-sha256"}
	}
	return []string{"curve25519-sha256"}
}

// SSHAdvice is how to turn on a hybrid key exchange for a server's OpenSSH.
func SSHAdvice(v Version, known bool) string {
	switch {
	case !known:
		return "Use OpenSSH 9.9 or later and put mlkem768x25519-sha256 first in KexAlgorithms; OpenSSH 8.5 to 9.8 has sntrup761x25519-sha512@openssh.com."
	case OpenSSHSupport(v) == "mlkem":
		return "Put mlkem768x25519-sha256 (and sntrup761x25519-sha512) first in KexAlgorithms in sshd_config, or remove the KexAlgorithms line to use OpenSSH's defaults, then reload sshd."
	case OpenSSHSupport(v) == "ntru":
		return "Add sntrup761x25519-sha512@openssh.com first in KexAlgorithms in sshd_config, or remove the KexAlgorithms line to use OpenSSH's defaults, then reload sshd. OpenSSH 9.9 adds ML-KEM."
	}
	return fmt.Sprintf("OpenSSH %s has no post-quantum key exchange: it came in 8.5, and is on by default from 9.0. Upgrade the operating system or OpenSSH.", v)
}

// KexInit is what an SSH server says in its first message: its banner and
// the methods it offers.
type KexInit struct {
	Banner   string   `json:"banner"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"host_keys"`
}

// ReadKexInit greets an SSH server and reads the key exchange methods it
// offers. It sends only its own banner, never a key exchange of its own,
// so no login is attempted. conn is closed by the caller.
func ReadKexInit(conn io.ReadWriter, deadline func(time.Time) error, timeout time.Duration) (KexInit, error) {
	if deadline != nil {
		_ = deadline(time.Now().Add(timeout))
	}
	if _, err := io.WriteString(conn, "SSH-2.0-DeaconGuard\r\n"); err != nil {
		return KexInit{}, err
	}
	reader := bufio.NewReaderSize(conn, 4096)
	var result KexInit
	// The server may send lines before its banner (RFC 4253, 4.2).
	for lines := 0; ; lines++ {
		if lines > 20 {
			return result, errors.New("no SSH banner")
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			return result, fmt.Errorf("no SSH banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			result.Banner = strings.TrimRight(line, "\r\n")
			break
		}
	}
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return result, fmt.Errorf("no key exchange from the server: %w", err)
	}
	length := binary.BigEndian.Uint32(header[:4])
	padding := int(header[4])
	if length < 2 || length > 64<<10 || padding+1 > int(length) {
		return result, errors.New("the server's key exchange message is malformed")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(reader, body); err != nil {
		return result, fmt.Errorf("the server's key exchange message is cut short: %w", err)
	}
	payload := body[:len(body)-padding]
	const kexInit = 20
	if len(payload) < 17 || payload[0] != kexInit {
		return result, errors.New("the server didn't start a key exchange")
	}
	rest := payload[17:]
	lists := make([][]string, 0, 2)
	for i := 0; i < 2; i++ {
		if len(rest) < 4 {
			return result, errors.New("the server's key exchange message is cut short")
		}
		n := binary.BigEndian.Uint32(rest[:4])
		if int(n) > len(rest)-4 {
			return result, errors.New("the server's key exchange message is malformed")
		}
		var names []string
		if n > 0 {
			names = strings.Split(string(rest[4:4+n]), ",")
		}
		lists = append(lists, names)
		rest = rest[4+n:]
	}
	result.Kex, result.HostKeys = lists[0], lists[1]
	return result, nil
}
