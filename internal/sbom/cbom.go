package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"deaconguard/internal/buildinfo"
)

// ErrNoCrypto is BuildCBOM's error for a scan without a quantum readiness
// result.
var ErrNoCrypto = errors.New("this scan has no cryptography inventory for a CBOM: run the Quantum readiness check (DeaconGuard 1.38.0 or later)")

// cryptoReport is the part of a scan report a CBOM is made from: the
// quantum readiness check's inventory.
type cryptoReport struct {
	ID           string `json:"report_id"`
	Address      string `json:"address"`
	OS           string `json:"os"`
	ScannedAt    string `json:"scanned_at"`
	CheckResults map[string]struct {
		Crypto *struct {
			OpenSSL        string   `json:"openssl"`
			OpenSSLMLKEM   bool     `json:"openssl_ml_kem"`
			OpenSSH        string   `json:"openssh"`
			SSHServer      bool     `json:"ssh_server"`
			SSHKex         []string `json:"ssh_kex"`
			SSHPostQuantum []string `json:"ssh_post_quantum"`
			HostKeys       []struct {
				Path      string `json:"path"`
				Algorithm string `json:"algorithm"`
			} `json:"host_keys"`
			Certificates []struct {
				Path      string    `json:"path"`
				Subject   string    `json:"subject"`
				Key       string    `json:"key"`
				Signature string    `json:"signature"`
				NotAfter  time.Time `json:"not_after"`
				CA        bool      `json:"ca"`
			} `json:"certificates"`
		} `json:"crypto"`
	} `json:"check_results"`
}

// BuildCBOM writes a cryptography bill of materials of a full scan report:
// CycloneDX 1.6 with the machine's SSH key exchange methods, SSH host keys
// and certificates as cryptographic assets, each algorithm marked with
// whether it resists a quantum computer. It returns a file name for it.
func BuildCBOM(report map[string]any) ([]byte, string, error) {
	encoded, err := json.Marshal(report)
	if err != nil {
		return nil, "", err
	}
	var scan cryptoReport
	if err := json.Unmarshal(encoded, &scan); err != nil {
		return nil, "", fmt.Errorf("read scan report: %w", err)
	}
	result, ok := scan.CheckResults["quantum"]
	if !ok || result.Crypto == nil {
		return nil, "", ErrNoCrypto
	}
	crypto := result.Crypto
	scanned, err := time.Parse(time.RFC3339, scan.ScannedAt)
	if err != nil {
		scanned = time.Now().UTC()
	}

	b := &cbomBuilder{algorithms: map[string]bool{}}
	if crypto.OpenSSL != "" {
		b.add(map[string]any{"type": "library", "bom-ref": "library:openssl", "name": "OpenSSL", "version": crypto.OpenSSL,
			"properties": []map[string]string{{"name": "deaconguard:ml-kem", "value": fmt.Sprint(crypto.OpenSSLMLKEM)}}})
	}
	if crypto.OpenSSH != "" {
		b.add(map[string]any{"type": "application", "bom-ref": "application:openssh", "name": "OpenSSH", "version": crypto.OpenSSH})
	}
	if crypto.SSHServer && len(crypto.SSHKex) > 0 {
		var refs []string
		for _, method := range crypto.SSHKex {
			refs = append(refs, b.algorithm(sshKexAlgorithm(method)))
		}
		b.add(map[string]any{"type": "cryptographic-asset", "bom-ref": "protocol:ssh", "name": "SSH server",
			"cryptoProperties": map[string]any{"assetType": "protocol",
				"protocolProperties": map[string]any{"type": "ssh", "version": "2.0", "cryptoRefArray": refs}},
			"properties": []map[string]string{{"name": "deaconguard:post-quantum", "value": fmt.Sprint(len(crypto.SSHPostQuantum) > 0)}}})
	}
	for _, key := range crypto.HostKeys {
		ref := b.algorithm(sshKeyAlgorithm(key.Algorithm))
		b.add(map[string]any{"type": "cryptographic-asset", "bom-ref": "key:" + key.Path, "name": path.Base(key.Path),
			"cryptoProperties": map[string]any{"assetType": "related-crypto-material",
				"relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": ref}},
			"properties": []map[string]string{{"name": "deaconguard:path", "value": key.Path}, {"name": "deaconguard:use", "value": "SSH host key"}}})
	}
	for index, certificate := range crypto.Certificates {
		keyRef := fmt.Sprintf("certificate-key:%d:%s", index, certificate.Path)
		b.add(map[string]any{"type": "cryptographic-asset", "bom-ref": keyRef, "name": "Public key of " + certificate.Subject,
			"cryptoProperties": map[string]any{"assetType": "related-crypto-material",
				"relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": b.algorithm(certificateKeyAlgorithm(certificate.Key))}}})
		properties := map[string]any{"subjectName": certificate.Subject, "certificateFormat": "X.509",
			"signatureAlgorithmRef": b.algorithm(signatureAlgorithm(certificate.Signature)), "subjectPublicKeyRef": keyRef}
		if !certificate.NotAfter.IsZero() {
			properties["notValidAfter"] = certificate.NotAfter.UTC().Format(time.RFC3339)
		}
		use := "certificate"
		if certificate.CA {
			use = "CA certificate"
		}
		b.add(map[string]any{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("certificate:%d:%s", index, certificate.Path), "name": certificate.Subject,
			"cryptoProperties": map[string]any{"assetType": "certificate", "certificateProperties": properties},
			"properties":       []map[string]string{{"name": "deaconguard:path", "value": certificate.Path}, {"name": "deaconguard:use", "value": use}}})
	}

	// Algorithms first, sorted, then everything that refers to them.
	sort.Slice(b.algorithmList, func(i, j int) bool {
		return b.algorithmList[i]["bom-ref"].(string) < b.algorithmList[j]["bom-ref"].(string)
	})
	components := append(b.algorithmList, b.components...)
	document := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuidFrom("cbom:"+scan.ID),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": scanned.UTC().Format(time.RFC3339),
			"tools": map[string]any{"components": []map[string]any{{
				"type": "application", "name": "DeaconGuard", "version": buildinfo.Version,
				"externalReferences": []map[string]string{{"type": "website", "url": "https://deaconguard.io"}},
			}}},
			"component": map[string]any{"type": "operating-system", "bom-ref": "host", "name": scan.Address, "description": scan.OS},
		},
		"components": components,
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(document); err != nil {
		return nil, "", err
	}
	return out.Bytes(), fmt.Sprintf("deaconguard-%s-%s.cbom.json", fileSafe(scan.Address), scanned.UTC().Format("20060102-150405")), nil
}

type cbomBuilder struct {
	components    []map[string]any
	algorithmList []map[string]any
	algorithms    map[string]bool
}

func (b *cbomBuilder) add(component map[string]any) { b.components = append(b.components, component) }

// algorithm adds an algorithm once and returns its bom-ref.
func (b *cbomBuilder) algorithm(a cbomAlgorithm) string {
	ref := "algorithm:" + a.name
	if b.algorithms[ref] {
		return ref
	}
	b.algorithms[ref] = true
	properties := map[string]any{"primitive": a.primitive}
	if a.parameters != "" {
		properties["parameterSetIdentifier"] = a.parameters
	}
	if a.curve != "" {
		properties["curve"] = a.curve
	}
	// 0 means a quantum computer breaks it; only levels we know are set.
	if a.level >= 0 {
		properties["nistQuantumSecurityLevel"] = a.level
	}
	b.algorithmList = append(b.algorithmList, map[string]any{"type": "cryptographic-asset", "bom-ref": ref, "name": a.name,
		"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": properties}})
	return ref
}

// cbomAlgorithm describes an algorithm; level is its NIST post-quantum
// security category, 0 for one a quantum computer breaks, -1 when unknown.
type cbomAlgorithm struct {
	name, primitive, parameters, curve string
	level                              int
}

func sshKexAlgorithm(method string) cbomAlgorithm {
	m := strings.ToLower(method)
	switch {
	case strings.HasPrefix(m, "mlkem768"):
		// ML-KEM-768 is NIST category 3; X25519 beside it only adds.
		return cbomAlgorithm{name: method, primitive: "kem", parameters: "768", level: 3}
	case strings.HasPrefix(m, "mlkem1024"):
		return cbomAlgorithm{name: method, primitive: "kem", parameters: "1024", level: 5}
	case strings.HasPrefix(m, "sntrup761"):
		return cbomAlgorithm{name: method, primitive: "kem", parameters: "761", level: -1}
	case strings.HasPrefix(m, "curve25519"):
		return cbomAlgorithm{name: method, primitive: "key-agree", curve: "Curve25519", level: 0}
	case strings.HasPrefix(m, "ecdh-sha2-nistp"):
		return cbomAlgorithm{name: method, primitive: "key-agree", curve: "P-" + strings.TrimPrefix(m, "ecdh-sha2-nistp"), level: 0}
	case strings.HasPrefix(m, "diffie-hellman"):
		return cbomAlgorithm{name: method, primitive: "key-agree", level: 0}
	case strings.Contains(m, "ext-info") || strings.HasPrefix(m, "kex-strict"):
		// Markers in the list, not key exchanges; kept as they were offered.
		return cbomAlgorithm{name: method, primitive: "other", level: -1}
	}
	return cbomAlgorithm{name: method, primitive: "unknown", level: -1}
}

func sshKeyAlgorithm(name string) cbomAlgorithm {
	m := strings.ToLower(name)
	switch {
	case strings.Contains(m, "ed25519"):
		return cbomAlgorithm{name: "Ed25519", primitive: "signature", curve: "Ed25519", level: 0}
	case strings.HasPrefix(m, "ecdsa-sha2-nistp"):
		return cbomAlgorithm{name: "ECDSA P-" + strings.TrimPrefix(m, "ecdsa-sha2-nistp"), primitive: "signature", curve: "P-" + strings.TrimPrefix(m, "ecdsa-sha2-nistp"), level: 0}
	case strings.Contains(m, "rsa"):
		return cbomAlgorithm{name: "RSA", primitive: "signature", level: 0}
	case strings.Contains(m, "dss"):
		return cbomAlgorithm{name: "DSA", primitive: "signature", level: 0}
	}
	return cbomAlgorithm{name: name, primitive: "signature", level: -1}
}

// certificateKeyAlgorithm reads a key as netscan.CertificateKey names it:
// "RSA 2048", "ECDSA P-256" or "Ed25519".
func certificateKeyAlgorithm(key string) cbomAlgorithm {
	kind, size, _ := strings.Cut(key, " ")
	switch kind {
	case "RSA":
		return cbomAlgorithm{name: key, primitive: "pke", parameters: size, level: 0}
	case "ECDSA":
		return cbomAlgorithm{name: key, primitive: "signature", curve: size, level: 0}
	case "Ed25519":
		return cbomAlgorithm{name: "Ed25519", primitive: "signature", curve: "Ed25519", level: 0}
	}
	return cbomAlgorithm{name: key, primitive: "unknown", level: -1}
}

// signatureAlgorithm reads Go's names, such as SHA256-RSA or ECDSA-SHA384.
func signatureAlgorithm(name string) cbomAlgorithm {
	m := strings.ToUpper(name)
	switch {
	case strings.Contains(m, "RSA"), strings.Contains(m, "ECDSA"), strings.Contains(m, "ED25519"), strings.Contains(m, "DSA"):
		return cbomAlgorithm{name: name, primitive: "signature", level: 0}
	}
	return cbomAlgorithm{name: name, primitive: "signature", level: -1}
}
