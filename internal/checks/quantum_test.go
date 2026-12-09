package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"deaconguard/internal/pqc"
)

func TestConfiguredKex(t *testing.T) {
	v96 := pqc.Version{Major: 9, Minor: 6}
	if got := configuredKex("", v96, true); len(pqc.HybridSSH(got)) == 0 {
		t.Errorf("defaults on 9.6 = %v", got)
	}
	if got := configuredKex("curve25519-sha256,ecdh-sha2-nistp256", v96, true); len(pqc.HybridSSH(got)) != 0 {
		t.Errorf("replaced = %v", got)
	}
	if got := configuredKex("-sntrup*", v96, true); len(pqc.HybridSSH(got)) != 0 {
		t.Errorf("removed = %v", got)
	}
	if got := configuredKex("+mlkem768x25519-sha256", pqc.Version{Major: 8, Minor: 4}, true); len(pqc.HybridSSH(got)) != 1 {
		t.Errorf("appended = %v", got)
	}
}

func TestParseCertificateFiles(t *testing.T) {
	// A certificate made in memory for the test; nothing is written to disk.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	block := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	output := "==> /etc/letsencrypt/live/shop/cert.pem <==\n" + block + "==> /etc/letsencrypt/archive/shop/cert1.pem <==\n" + block +
		"==> /etc/pki/tls/certs/ca-bundle.crt <==\n" + strings.Repeat(block, 11) + "==> /etc/nginx/empty.pem <==\n"
	got := parseCertificateFiles([]byte(output))
	if len(got) != 1 || got[0].Path != "/etc/letsencrypt/live/shop/cert.pem" || got[0].Subject != "shop.test" || got[0].Key != "ECDSA P-256" {
		t.Errorf("%+v", got)
	}
	if !strings.Contains(quantumCertificates, "BEGIN CERTIFICATE") || strings.Contains(quantumCertificates, "cat ") {
		t.Error("the certificate command must print certificate blocks only")
	}
}
