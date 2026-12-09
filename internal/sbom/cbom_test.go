package sbom

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestBuildCBOM(t *testing.T) {
	report := map[string]any{
		"report_id": "abc", "address": "shop-01", "os": "Ubuntu 24.04", "scanned_at": "2026-12-09T10:00:00Z",
		"check_results": map[string]any{"quantum": map[string]any{"crypto": map[string]any{
			"openssl": "3.0.13", "openssl_ml_kem": false, "openssh": "9.6", "ssh_server": true,
			"ssh_kex":          []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-s"},
			"ssh_post_quantum": []string{"sntrup761x25519-sha512@openssh.com"},
			"host_keys": []map[string]string{
				{"path": "/etc/ssh/ssh_host_ed25519_key.pub", "algorithm": "ssh-ed25519"},
				{"path": "/etc/ssh/ssh_host_rsa_key.pub", "algorithm": "ssh-rsa"},
			},
			"certificates": []map[string]any{
				{"path": "/etc/nginx/shop.crt", "subject": "shop.example", "key": "ECDSA P-256", "signature": "ECDSA-SHA256", "not_after": "2027-03-01T00:00:00Z"},
			},
		}}},
	}
	contents, name, err := BuildCBOM(report)
	if err != nil {
		t.Fatal(err)
	}
	if name != "deaconguard-shop-01-20261209-100000.cbom.json" {
		t.Errorf("name %q", name)
	}
	var document struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Ref              string `json:"bom-ref"`
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType           string         `json:"assetType"`
				AlgorithmProperties map[string]any `json:"algorithmProperties"`
				ProtocolProperties  struct {
					CryptoRefArray []string `json:"cryptoRefArray"`
				} `json:"protocolProperties"`
				RelatedCryptoMaterialProperties struct {
					AlgorithmRef string `json:"algorithmRef"`
				} `json:"relatedCryptoMaterialProperties"`
				CertificateProperties struct {
					SignatureAlgorithmRef string `json:"signatureAlgorithmRef"`
					SubjectPublicKeyRef   string `json:"subjectPublicKeyRef"`
					NotValidAfter         string `json:"notValidAfter"`
				} `json:"certificateProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(contents, &document); err != nil {
		t.Fatal(err)
	}
	if document.SpecVersion != "1.6" {
		t.Errorf("spec %s", document.SpecVersion)
	}
	refs := map[string]bool{}
	levels := map[string]any{}
	kinds := map[string]int{}
	for _, c := range document.Components {
		if refs[c.Ref] {
			t.Errorf("bom-ref %s twice", c.Ref)
		}
		refs[c.Ref] = true
		kinds[c.CryptoProperties.AssetType]++
		if c.CryptoProperties.AssetType == "algorithm" {
			levels[c.Name] = c.CryptoProperties.AlgorithmProperties["nistQuantumSecurityLevel"]
		}
	}
	for _, c := range document.Components {
		var pointers []string
		pointers = append(pointers, c.CryptoProperties.ProtocolProperties.CryptoRefArray...)
		for _, ref := range []string{c.CryptoProperties.RelatedCryptoMaterialProperties.AlgorithmRef,
			c.CryptoProperties.CertificateProperties.SignatureAlgorithmRef, c.CryptoProperties.CertificateProperties.SubjectPublicKeyRef} {
			if ref != "" {
				pointers = append(pointers, ref)
			}
		}
		for _, ref := range pointers {
			if !refs[ref] {
				t.Errorf("%s points at %s, which isn't in the CBOM", c.Ref, ref)
			}
		}
	}
	// 1 protocol, 2 host keys + 1 certificate key, 1 certificate.
	if kinds["protocol"] != 1 || kinds["related-crypto-material"] != 3 || kinds["certificate"] != 1 {
		t.Errorf("asset types %v", kinds)
	}
	if levels["curve25519-sha256"] != float64(0) || levels["Ed25519"] != float64(0) || levels["RSA"] != float64(0) {
		t.Errorf("classical algorithms should be level 0: %v", levels)
	}
	if levels["sntrup761x25519-sha512@openssh.com"] != nil {
		t.Errorf("sntrup761's level isn't known, so it shouldn't be set: %v", levels)
	}
	if !strings.Contains(string(contents), `"notValidAfter": "2027-03-01T00:00:00Z"`) {
		t.Error("certificate expiry missing")
	}

	mlkem := sshKexAlgorithm("mlkem768x25519-sha256")
	if mlkem.primitive != "kem" || mlkem.level != 3 {
		t.Errorf("mlkem768: %+v", mlkem)
	}
}

func TestBuildCBOMWithoutQuantumCheck(t *testing.T) {
	_, _, err := BuildCBOM(map[string]any{"report_id": "x", "check_results": map[string]any{"packages": map[string]any{}}})
	if !errors.Is(err, ErrNoCrypto) {
		t.Errorf("got %v", err)
	}
}
