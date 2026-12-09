package cli

import (
	"fmt"
	"io"
	"strings"

	"deaconguard/internal/containers"
	"deaconguard/internal/inventory"
	"deaconguard/internal/pqc"
)

// imageCrypto is what an image's packages say about post-quantum key
// exchange: the OpenSSL its programs use and the OpenSSH it ships.
type imageCrypto struct {
	OpenSSL      string `json:"openssl,omitempty"`
	OpenSSLMLKEM bool   `json:"openssl_ml_kem"`
	OpenSSH      string `json:"openssh,omitempty"`
	SSHServer    bool   `json:"ssh_server"`
	// OpenSSHPostQuantum is "mlkem", "ntru" or "" (none).
	OpenSSHPostQuantum string `json:"openssh_post_quantum,omitempty"`
}

func readImageCrypto(image containers.Inventory) *imageCrypto {
	var packages []inventoryPackage
	for _, parse := range []struct {
		contents string
		read     func(string) ([]inventory.Package, error)
	}{{image.DPKGStatus, inventory.ParseDPKGStatus}, {image.RPMQuery, inventory.ParseRPMQuery}, {image.APKInstalled, inventory.ParseAPKInstalled}} {
		if strings.TrimSpace(parse.contents) == "" {
			continue
		}
		found, _ := parse.read(parse.contents)
		for _, p := range found {
			packages = append(packages, inventoryPackage{p.Name, p.Version})
		}
	}
	return cryptoFromPackages(packages)
}

type inventoryPackage struct{ name, version string }

func cryptoFromPackages(packages []inventoryPackage) *imageCrypto {
	crypto := &imageCrypto{}
	for _, p := range packages {
		v, ok := pqc.PackageVersion(p.version)
		if !ok {
			continue
		}
		switch {
		case pqc.OpenSSLPackages[p.name] && (crypto.OpenSSL == "" || strings.HasPrefix(p.name, "libssl") || p.name == "openssl-libs"):
			crypto.OpenSSL, crypto.OpenSSLMLKEM = v.String(), pqc.OpenSSLHasMLKEM(v)
		case pqc.OpenSSHPackages[p.name]:
			crypto.OpenSSH, crypto.OpenSSHPostQuantum = v.String(), pqc.OpenSSHSupport(v)
			crypto.SSHServer = crypto.SSHServer || p.name == "openssh-server" || p.name == "openssh"
		}
	}
	if crypto.OpenSSL == "" && crypto.OpenSSH == "" {
		return nil
	}
	return crypto
}

// postQuantum reports whether everything the image ships for key exchange
// offers a post-quantum one: OpenSSL with ML-KEM, and OpenSSH with ML-KEM
// or sntrup761. An image with neither has nothing to fail on.
func (c *imageCrypto) postQuantum() bool {
	return (c.OpenSSL == "" || c.OpenSSLMLKEM) && (c.OpenSSH == "" || c.OpenSSHPostQuantum != "")
}

// line is the image scan's one line on post-quantum readiness.
func (c *imageCrypto) line() string {
	var parts []string
	if c.OpenSSL != "" {
		if c.OpenSSLMLKEM {
			parts = append(parts, fmt.Sprintf("OpenSSL %s has ML-KEM (X25519MLKEM768)", c.OpenSSL))
		} else {
			parts = append(parts, fmt.Sprintf("OpenSSL %s has no ML-KEM (3.5 adds it)", c.OpenSSL))
		}
	}
	if c.OpenSSH != "" {
		what := "client"
		if c.SSHServer {
			what = "server"
		}
		switch c.OpenSSHPostQuantum {
		case "mlkem":
			parts = append(parts, fmt.Sprintf("OpenSSH %s %s has ML-KEM", c.OpenSSH, what))
		case "ntru":
			parts = append(parts, fmt.Sprintf("OpenSSH %s %s has sntrup761 (9.9 adds ML-KEM)", c.OpenSSH, what))
		default:
			parts = append(parts, fmt.Sprintf("OpenSSH %s %s has no post-quantum key exchange", c.OpenSSH, what))
		}
	}
	return "Post-quantum: " + strings.Join(parts, "; ")
}

func showCrypto(crypto *imageCrypto, output io.Writer) {
	if crypto != nil {
		fmt.Fprintln(output, crypto.line())
	}
}
