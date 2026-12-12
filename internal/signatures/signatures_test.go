package signatures

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type tagSignature struct {
	Digest      string            `json:"digest"`
	Payload     string            `json:"payload"`
	Annotations map[string]string `json:"annotations"`
}

// The signature of DeaconGuard's own 1.42.0 image, as its registry has it.
func ownSignature(t *testing.T) tagSignature {
	data, err := os.ReadFile("testdata/deaconguard-1.42.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var own tagSignature
	if err := json.Unmarshal(data, &own); err != nil {
		t.Fatal(err)
	}
	return own
}

func TestOwnRelease(t *testing.T) {
	own := ownSignature(t)
	got := Checker{}.CheckTag(own.Digest, []byte(own.Payload), own.Annotations)
	if got.State != Verified || got.Signer != "https://github.com/Cloudopsshell/deaconguard/.github/workflows/release.yml@refs/tags/v1.42.0" ||
		got.Issuer != "https://token.actions.githubusercontent.com" || got.SignedAt != "2026-12-12T20:22:22Z" {
		t.Fatalf("own release: %+v", got)
	}
	other := "sha256:" + strings.Repeat("0", 64)
	if got := (Checker{}).CheckTag(other, []byte(own.Payload), own.Annotations); got.State != Invalid || got.Signer != "" {
		t.Errorf("copied to another image: %+v", got)
	}
	forged := strings.Replace(own.Payload, own.Digest, other, 1)
	if got := (Checker{}).CheckTag(other, []byte(forged), own.Annotations); got.State != Invalid {
		t.Errorf("statement changed to another image: %+v", got)
	}
	later := ownSignature(t)
	later.Annotations[annotationBundle] = strings.Replace(later.Annotations[annotationBundle], `"integratedTime":17`, `"integratedTime":18`, 1)
	if got := (Checker{}).CheckTag(own.Digest, []byte(own.Payload), later.Annotations); got.State != Invalid {
		t.Errorf("time changed: %+v", got)
	}
	delete(later.Annotations, annotationBundle)
	if got := (Checker{}).CheckTag(own.Digest, []byte(own.Payload), later.Annotations); got.State != Unchecked {
		t.Errorf("no log record: %+v", got)
	}
}

// service is a signing service of the test's own: an authority, a log of
// certificates, a log of signatures and a timestamp authority.
type service struct {
	t                             *testing.T
	root                          *x509.Certificate
	rootKey, certificates, stamps *ecdsa.PrivateKey
	log                           crypto.Signer
	trust                         *trust
	now                           time.Time
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func keyID(t *testing.T, key crypto.PublicKey) [32]byte {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(der)
}

func newService(t *testing.T) *service {
	s := &service{t: t, rootKey: newKey(t), certificates: newKey(t), stamps: newKey(t), now: time.Now().UTC().Truncate(time.Second)}
	_, log, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.log = log
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: s.now.Add(-time.Hour),
		NotAfter: s.now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	s.root = s.create(template, template, &s.rootKey.PublicKey)
	stamp := s.create(&x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: s.now.Add(-time.Hour), NotAfter: s.now.Add(time.Hour)}, s.root, &s.stamps.PublicKey)
	s.trust = &trust{roots: []*x509.Certificate{s.root}, logs: map[[32]byte]crypto.PublicKey{keyID(t, s.log.Public()): s.log.Public()},
		certificateLogs: map[[32]byte]crypto.PublicKey{keyID(t, &s.certificates.PublicKey): &s.certificates.PublicKey},
		timestamps:      []timestampAuthority{{stamp, s.now.Add(-time.Hour)}}}
	return s
}

func (s *service) create(template, parent *x509.Certificate, key crypto.PublicKey) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key, s.rootKey)
	if err != nil {
		s.t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		s.t.Fatal(err)
	}
	return certificate
}

func (s *service) sign(key crypto.Signer, message []byte) []byte {
	if _, ok := key.(ed25519.PrivateKey); ok {
		signature, _ := key.Sign(rand.Reader, message, crypto.Hash(0))
		return signature
	}
	sum := sha256.Sum256(message)
	signature, err := key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		s.t.Fatal(err)
	}
	return signature
}

// leaf gives out a logged certificate for a name.
func (s *service) leaf(key *ecdsa.PrivateKey, set func(*x509.Certificate)) *x509.Certificate {
	template := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: s.now.Add(-time.Minute), NotAfter: s.now.Add(9 * time.Minute),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, KeyUsage: x509.KeyUsageDigitalSignature}
	issuer, _ := asn1.MarshalWithParams("https://login.example", "utf8")
	template.ExtraExtensions = []pkix.Extension{{Id: oidIssuerText, Value: issuer}}
	set(template)
	before := s.create(template, s.root, &key.PublicKey).RawTBSCertificate
	issuerKey := sha256.Sum256(s.root.RawSubjectPublicKeyInfo)
	at := binary.BigEndian.AppendUint64(nil, uint64(s.now.UnixMilli()))
	message := bytes.Join([][]byte{{0, 0}, at, {0, 1}, issuerKey[:], {byte(len(before) >> 16), byte(len(before) >> 8), byte(len(before))}, before, {0, 0}}, nil)
	signature := s.sign(s.certificates, message)
	id := keyID(s.t, &s.certificates.PublicKey)
	record := bytes.Join([][]byte{{0}, id[:], at, {0, 0, 4, 3}, binary.BigEndian.AppendUint16(nil, uint16(len(signature))), signature}, nil)
	list := append(binary.BigEndian.AppendUint16(nil, uint16(len(record))), record...)
	value, _ := asn1.Marshal(append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...))
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: oidLogExtension, Value: value})
	return s.create(template, s.root, &key.PublicKey)
}

// timestamp is an RFC 3161 answer for a signature.
func (s *service) timestamp(signature []byte, at time.Time) []byte {
	marshal := func(value any, parameters string) []byte {
		der, err := asn1.MarshalWithParams(value, parameters)
		if err != nil {
			s.t.Fatal(err)
		}
		return der
	}
	raw := func(der []byte) asn1.RawValue { return asn1.RawValue{FullBytes: der} }
	type algorithm struct{ ID asn1.ObjectIdentifier }
	imprint := sha256.Sum256(signature)
	content := marshal(struct {
		Version int
		Policy  asn1.ObjectIdentifier
		Imprint struct {
			Hash  algorithm
			Value []byte
		}
		Serial int
		Time   time.Time `asn1:"generalized"`
	}{1, asn1.ObjectIdentifier{1, 2, 3}, struct {
		Hash  algorithm
		Value []byte
	}{algorithm{oidSHA256}, imprint[:]}, 7, at}, "")
	sum := sha256.Sum256(content)
	attributes := marshal([]any{struct {
		ID     asn1.ObjectIdentifier
		Values [][]byte `asn1:"set"`
	}{oidDigest, [][]byte{sum[:]}}}, "set")
	signed := s.sign(s.stamps, attributes)
	implicit := append([]byte{0xa0}, attributes[1:]...)
	signer := marshal([]asn1.RawValue{raw(marshal(1, "")), raw(marshal([]int{1}, "")), raw(marshal(algorithm{oidSHA256}, "")), raw(implicit),
		raw(marshal(algorithm{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, "")), raw(marshal(signed, ""))}, "")
	inside := marshal([]asn1.RawValue{raw(marshal(oidTimestamp, "")), raw(wrap(2, 0, marshal(content, "")))}, "")
	data := marshal([]asn1.RawValue{raw(marshal(3, "")), raw(wrap(0, asn1.TagSet, marshal(algorithm{oidSHA256}, ""))), raw(inside), raw(wrap(0, asn1.TagSet, signer))}, "")
	token := marshal([]asn1.RawValue{raw(marshal(oidSignedData, "")), raw(wrap(2, 0, data))}, "")
	return marshal([]asn1.RawValue{raw(marshal([]int{0}, "")), raw(token)}, "")
}

const image = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

type object = map[string]any

// bundle signs a statement about image, recorded as the third of five in
// the log, the way the logs that started in 2025 record it.
func (s *service) bundle(key *ecdsa.PrivateKey, certificate *x509.Certificate, predicate string) object {
	payload := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"%s"}}],"predicateType":"%s"}`, image[7:], predicate)
	kind := "application/vnd.in-toto+json"
	signature := s.sign(key, fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(kind), kind, len(payload), payload))
	hash := sha256.Sum256(payload)
	body, _ := json.Marshal(object{"apiVersion": "0.0.2", "kind": "dsse", "spec": object{"dsseV002": object{
		"payloadHash": object{"algorithm": "SHA2_256", "digest": hash[:]},
		"signatures":  []any{object{"content": signature, "verifier": object{"x509Certificate": object{"rawBytes": certificate.Raw}}}}}}})
	leaf := func(data []byte) []byte { sum := sha256.Sum256(append([]byte{0}, data...)); return sum[:] }
	join := func(a, b []byte) []byte {
		sum := sha256.Sum256(bytes.Join([][]byte{{1}, a, b}, nil))
		return sum[:]
	}
	first, fourth, fifth := join(leaf([]byte("a")), leaf([]byte("b"))), leaf([]byte("d")), leaf([]byte("e"))
	root := join(join(first, join(leaf(body), fourth)), fifth)
	text := "log.example\n5\n" + base64.StdEncoding.EncodeToString(root) + "\n"
	id := keyID(s.t, s.log.Public())
	line := "— log.example " + base64.StdEncoding.EncodeToString(append([]byte{1, 2, 3, 4}, s.sign(s.log, []byte(text))...)) + "\n"
	return object{"dsseEnvelope": object{"payload": payload, "payloadType": kind, "signatures": []any{object{"sig": signature}}},
		"verificationMaterial": object{"certificate": object{"rawBytes": certificate.Raw},
			"tlogEntries": []any{object{"logIndex": "2", "logId": object{"keyId": id[:]}, "canonicalizedBody": body,
				"inclusionProof": object{"logIndex": "2", "treeSize": "5", "rootHash": root, "hashes": []any{fourth, first, fifth},
					"checkpoint": object{"envelope": text + "\n" + line}}}},
			"timestampVerificationData": object{"rfc3161Timestamps": []any{object{"signedTimestamp": s.timestamp(signature, s.now)}}}}}
}

func TestBundle(t *testing.T) {
	s := newService(t)
	key := newKey(t)
	address, _ := url.Parse("https://code.example/app/build.yml@main")
	certificate := s.leaf(key, func(c *x509.Certificate) { c.URIs = []*url.URL{address} })
	checker := Checker{trust: s.trust}
	const signing = "https://sigstore.dev/cosign/sign/v1"
	check := func(checker Checker, change func(object)) Signature {
		t.Helper()
		b := s.bundle(key, certificate, signing)
		change(b)
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := checker.CheckBundle(image, data)
		if !ok {
			t.Fatal("not taken for a signature")
		}
		return got
	}
	material := func(b object) object { return b["verificationMaterial"].(object) }
	entry := func(b object) object { return material(b)["tlogEntries"].([]any)[0].(object) }
	got := check(checker, func(object) {})
	if got.State != Verified || got.Signer != address.String() || got.Issuer != "https://login.example" || got.SignedAt != s.now.Format(time.RFC3339) {
		t.Fatalf("bundle: %+v", got)
	}
	stranger := newService(t)
	for _, test := range []struct {
		name, state, detail string
		checker             Checker
		change              func(object)
	}{
		{"no timestamp", Unchecked, "when the signature was made", checker, func(b object) { delete(material(b), "timestampVerificationData") }},
		{"a timestamp by someone else", Unchecked, "when the signature was made", checker, func(b object) {
			sig := b["dsseEnvelope"].(object)["signatures"].([]any)[0].(object)["sig"].([]byte)
			material(b)["timestampVerificationData"] = object{"rfc3161Timestamps": []any{object{"signedTimestamp": stranger.timestamp(sig, s.now)}}}
		}},
		{"a timestamp of something else", Unchecked, "when the signature was made", checker, func(b object) {
			material(b)["timestampVerificationData"] = object{"rfc3161Timestamps": []any{object{"signedTimestamp": s.timestamp([]byte("other"), s.now)}}}
		}},
		{"signed after the certificate ended", Invalid, "wasn't valid", checker, func(b object) {
			sig := b["dsseEnvelope"].(object)["signatures"].([]any)[0].(object)["sig"].([]byte)
			material(b)["timestampVerificationData"] = object{"rfc3161Timestamps": []any{object{"signedTimestamp": s.timestamp(sig, s.now.Add(30*time.Minute))}}}
		}},
		{"another log", Unchecked, "doesn't know", checker, func(b object) { entry(b)["logId"] = object{"keyId": make([]byte, 32)} }},
		{"a hash of the proof changed", Invalid, "isn't right", checker, func(b object) {
			entry(b)["inclusionProof"].(object)["hashes"].([]any)[0] = make([]byte, 32)
		}},
		{"a checkpoint signed by someone else", Invalid, "isn't right", checker, func(b object) {
			point := entry(b)["inclusionProof"].(object)["checkpoint"].(object)
			text, _, _ := strings.Cut(point["envelope"].(string), "\n\n")
			point["envelope"] = text + "\n\n— log.example " + base64.StdEncoding.EncodeToString(append([]byte{1, 2, 3, 4}, stranger.sign(stranger.log, []byte(text+"\n"))...)) + "\n"
		}},
		{"the record of another signature", Invalid, "different signature", checker, func(b object) {
			material(b)["tlogEntries"] = material(s.bundle(key, certificate, signing))["tlogEntries"]
		}},
		{"no log record", Unchecked, "no record", checker, func(b object) { delete(material(b), "tlogEntries") }},
		{"a newer kind of record", Unchecked, "a kind", checker, func(b object) { entry(b)["canonicalizedBody"] = []byte(`{"kind":"new"}`) }},
		{"the payload changed", Invalid, "different image", checker, func(b object) {
			e := b["dsseEnvelope"].(object)
			e["payload"] = bytes.Replace(e["payload"].([]byte), []byte("1111"), []byte("2222"), 1)
		}},
		{"the payload's spacing changed", Invalid, "doesn't match its certificate", checker, func(b object) {
			e := b["dsseEnvelope"].(object)
			e["payload"] = append(e["payload"].([]byte), ' ')
		}},
		{"another authority", Unchecked, "doesn't know", Checker{trust: &trust{roots: []*x509.Certificate{stranger.root}, logs: s.trust.logs, timestamps: s.trust.timestamps}}, func(object) {}},
		{"certificates not logged where known", Unchecked, "isn't recorded", Checker{trust: &trust{roots: s.trust.roots, logs: s.trust.logs, timestamps: s.trust.timestamps}}, func(object) {}},
		{"a key instead of a certificate", Unchecked, "own key", checker, func(b object) { delete(material(b), "certificate") }},
		{"another form", Unchecked, "isn't in a form", checker, func(b object) { delete(b, "dsseEnvelope") }},
	} {
		if got := check(test.checker, test.change); got.State != test.state || !strings.Contains(got.Detail, test.detail) || got.Signer != "" {
			t.Errorf("%s: got %+v, want %s (%s)", test.name, got, test.state, test.detail)
		}
	}
	withKey := Checker{Keys: []crypto.PublicKey{&newKey(t).PublicKey, &key.PublicKey}, trust: s.trust}
	if got := check(withKey, func(b object) { delete(material(b), "certificate") }); got.State != Verified || got.Signer != fingerprint(&key.PublicKey) {
		t.Errorf("the right key: %+v", got)
	}
	wrongKey := Checker{Keys: []crypto.PublicKey{&newKey(t).PublicKey}}
	if got := check(wrongKey, func(b object) { delete(material(b), "certificate") }); got.State != Unchecked {
		t.Errorf("the wrong key: %+v", got)
	}

	data, _ := json.Marshal(s.bundle(key, certificate, "https://slsa.dev/provenance/v1"))
	if got, ok := checker.CheckBundle(image, data); !ok || got.State != Verified || got.Kind != KindProvenance {
		t.Errorf("provenance: %+v %v", got, ok)
	}
	data, _ = json.Marshal(s.bundle(key, certificate, "https://spdx.dev/Document"))
	if got, ok := checker.CheckBundle(image, data); ok {
		t.Errorf("a list of contents was taken for a signature: %+v", got)
	}
}

func TestCertificate(t *testing.T) {
	s := newService(t)
	key := newKey(t)
	// A name of a kind Go doesn't know, in a critical extension.
	text, _ := asn1.MarshalWithParams("builder!company", "utf8")
	id, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7})
	names := wrap(0, asn1.TagSequence, wrap(2, 0, append(id, wrap(2, 0, text)...)))
	other := s.leaf(key, func(c *x509.Certificate) {
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidAlternativeName, Critical: true, Value: names})
	})
	if who, err := s.trust.signer(other, nil, s.now); err != nil || who.signer != "builder!company" {
		t.Errorf("another kind of name: %+v %v", who, err)
	}
	nameless := s.leaf(key, func(*x509.Certificate) {})
	if who, err := s.trust.signer(nameless, nil, s.now); err == nil {
		t.Errorf("a certificate without a name was accepted: %+v", who)
	}
	server := s.leaf(key, func(c *x509.Certificate) {
		c.EmailAddresses, c.ExtKeyUsage = []string{"a@example.com"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	if who, err := s.trust.signer(server, nil, s.now); err == nil {
		t.Errorf("a certificate for something else was accepted: %+v", who)
	}
	// The log's word is for one certificate only.
	good := s.leaf(key, func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.com"} })
	var records pkix.Extension
	for _, extension := range good.Extensions {
		if extension.Id.Equal(oidLogExtension) {
			records = extension
		}
	}
	secret := s.create(&x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: s.now.Add(-time.Minute), NotAfter: s.now.Add(time.Minute), EmailAddresses: []string{"b@example.com"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, ExtraExtensions: []pkix.Extension{records}}, s.root, &key.PublicKey)
	if _, err := s.trust.signer(secret, nil, s.now); err == nil || !strings.Contains(err.Error(), "wrong log record") {
		t.Errorf("another certificate's log record was accepted: %v", err)
	}
}

// Nothing a registry can send may crash the checker.
func TestDamaged(t *testing.T) {
	s := newService(t)
	key := newKey(t)
	certificate := s.leaf(key, func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.com"} })
	token := s.timestamp([]byte("x"), s.now)
	for at := range token {
		changed := bytes.Clone(token)
		changed[at] ^= 0xff
		s.trust.timestamp(changed, []byte("x"))
		s.trust.timestamp(token[:at], []byte("x"))
	}
	list, _, _ := withoutLogExtension(certificate)
	if len(list) == 0 {
		t.Fatal("no log records")
	}
	for at := range certificate.Raw {
		changed := bytes.Clone(certificate.Raw)
		changed[at] ^= 0x7f
		if parsed, err := x509.ParseCertificate(changed); err == nil {
			if who, err := s.trust.signer(parsed, nil, s.now); err == nil {
				t.Fatalf("a changed certificate was accepted: %+v", who)
			}
		}
	}
	data, _ := json.Marshal(s.bundle(key, certificate, "https://sigstore.dev/cosign/sign/v1"))
	for at := range data {
		(Checker{trust: s.trust}).CheckBundle(image, data[:at])
	}
	for _, text := range []string{"null", "[]", "{}", `{"dsseEnvelope":{"signatures":[null]}}`, `{"dsseEnvelope":{"signatures":[]}}`} {
		(Checker{}).CheckBundle(image, []byte(text))
		(Checker{}).CheckTag(image, []byte(text), nil)
	}
}

func TestKeyOnTag(t *testing.T) {
	s := newService(t)
	key := newKey(t)
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + image + `"}}}`)
	annotations := map[string]string{annotationSignature: base64.StdEncoding.EncodeToString(s.sign(key, payload))}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	if got := (Checker{Keys: []crypto.PublicKey{public}}).CheckTag(image, payload, annotations); got.State != Verified || got.Signer != "key sha256:"+hexID(t, key) {
		t.Errorf("with the key: %+v", got)
	}
	if got := (Checker{}).CheckTag(image, payload, annotations); got.State != Unchecked {
		t.Errorf("without the key: %+v", got)
	}
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil || !strings.Contains(err.Error(), "public one") {
		t.Errorf("a private key: %v", err)
	}
}

func hexID(t *testing.T, key *ecdsa.PrivateKey) string {
	id := keyID(t, &key.PublicKey)
	return hex.EncodeToString(id[:])
}

func TestSummarizeAndSignedBy(t *testing.T) {
	good := Signature{State: Verified, Signer: "https://github.com/a/b/.github/workflows/r.yml@refs/tags/v1"}
	bad := Signature{State: Invalid, Detail: "wrong"}
	for _, test := range []struct {
		list  []Signature
		state string
	}{{nil, Unsigned}, {[]Signature{bad}, Invalid}, {[]Signature{bad, {State: Unchecked}}, Unchecked}, {[]Signature{bad, good}, Verified}} {
		if got := Summarize(test.list); got.State != test.state {
			t.Errorf("%v: got %s", test.list, got.State)
		}
	}
	result := Summarize([]Signature{good, {State: Invalid, Signer: "x@example.com"}})
	for pattern, want := range map[string]bool{
		good.Signer: true, "https://github.com/a/b/*": true, "https://github.com/a/*/r.yml@refs/tags/*": true, "*@refs/tags/v1": true, "*": true,
		"https://github.com/a/": false, "https://github.com/a": false, "github.com/*": false, "*@refs/tags/v2": false, "x@example.com": false, "": false,
	} {
		if result.SignedBy(pattern) != want {
			t.Errorf("SignedBy(%q) is %v", pattern, !want)
		}
	}
}
