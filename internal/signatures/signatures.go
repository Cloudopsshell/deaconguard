// Package signatures checks who signed a container image. It reads the two
// formats Sigstore's tools write (a signature beside the image under a
// ".sig" tag, and a bundle attached to the image), and checks each against
// the public Sigstore service or a public key the user gives. It is given
// the signatures' bytes: it makes no requests and runs nothing.
package signatures

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// States of an image, or of one signature on it.
const (
	// Verified: the signature is right, and by whom is known.
	Verified = "verified"
	// Unchecked: signed, but with a key or authority DeaconGuard doesn't
	// know, or in a format it doesn't read.
	Unchecked = "unchecked"
	// Invalid: there is a signature, and it isn't right for this image.
	Invalid = "invalid"
	// Unsigned: the registry has no signature for the image.
	Unsigned = "unsigned"
	// Unknown: whether the image is signed couldn't be read.
	Unknown = "unknown"
)

// Result is what is known of an image's signatures.
type Result struct {
	State string `json:"state"`
	// Detail says why, in a sentence.
	Detail     string      `json:"detail,omitempty"`
	Signatures []Signature `json:"signatures,omitempty"`
}

// Signature is one signature on an image.
type Signature struct {
	State string `json:"state"`
	// Signer is who signed: a workflow's address, an email address, or
	// the fingerprint of the key used. Only a verified signature has it.
	Signer string `json:"signer,omitempty"`
	// Issuer is who the signer signed in with, such as GitHub Actions.
	Issuer   string `json:"issuer,omitempty"`
	SignedAt string `json:"signed_at,omitempty"`
	// Kind is "signature", or "provenance" for a signed statement of how
	// the image was built.
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// Kinds of signature.
const (
	KindSignature  = "signature"
	KindProvenance = "provenance"
)

// Checker checks signatures.
type Checker struct {
	// Keys are public keys the user trusts, for images signed with a key.
	Keys  []crypto.PublicKey
	trust *trust // the public Sigstore service; tests set their own
}

func (c Checker) trusted() *trust {
	if c.trust != nil {
		return c.trust
	}
	return &publicSigstore
}

// unchecked is an error that says the signature can't be judged, not that
// it is wrong.
type unchecked string

func (u unchecked) Error() string { return string(u) }

// signed is what a signature that checks out says.
type signed struct {
	signer, issuer string
	at             time.Time
}

func finish(kind string, who signed, err error) Signature {
	signature := Signature{State: Verified, Kind: kind, Signer: who.signer, Issuer: who.issuer}
	if !who.at.IsZero() {
		signature.SignedAt = who.at.UTC().Format(time.RFC3339)
	}
	if err != nil {
		signature = Signature{State: Invalid, Kind: kind, Detail: err.Error()}
		var reason unchecked
		if errors.As(err, &reason) {
			signature.State = Unchecked
		}
	}
	return signature
}

// Summarize is the state of an image with these signatures: verified if any
// of them is, since anyone who can push to a repository can add one more.
func Summarize(list []Signature) Result {
	result := Result{State: Unsigned, Detail: "No signature beside this image in the registry. A few publishers keep theirs in another repository.", Signatures: list}
	for _, state := range []string{Verified, Unchecked, Invalid} {
		for _, signature := range list {
			if signature.State == state {
				result.State, result.Detail = state, signature.Detail
				return result
			}
		}
	}
	return result
}

// SignedBy reports whether a verified signature is by a signer matching
// pattern, in which * stands for any text.
func (r Result) SignedBy(pattern string) bool {
	for _, signature := range r.Signatures {
		if signature.State == Verified && matches(pattern, signature.Signer) {
			return true
		}
	}
	return false
}

// IssuerName is an issuer as people know it, or its address.
func IssuerName(issuer string) string {
	switch issuer {
	case "https://token.actions.githubusercontent.com":
		return "GitHub Actions"
	case "https://github.com/login/oauth":
		return "GitHub"
	case "https://accounts.google.com":
		return "Google"
	case "https://gitlab.com":
		return "GitLab"
	case "https://login.microsoftonline.com":
		return "Microsoft"
	}
	return issuer
}

// Lines say the result in text, a line per verified signer.
func (r Result) Lines() []string {
	if r.State != Verified {
		word := map[string]string{Unchecked: "signed, not verified", Invalid: "wrong", Unsigned: "none", Unknown: "unknown"}[r.State]
		return []string{word + ". " + r.Detail}
	}
	var lines []string
	for _, signature := range r.Signatures {
		if signature.State != Verified {
			continue
		}
		line := "verified, by " + signature.Signer
		if signature.Kind == KindProvenance {
			line = "verified build statement, by " + signature.Signer
		}
		if signature.Issuer != "" {
			line += " (" + IssuerName(signature.Issuer) + ")"
		}
		if len(signature.SignedAt) >= 10 {
			line += " on " + signature.SignedAt[:10]
		}
		lines = append(lines, line)
	}
	return lines
}

func matches(pattern, text string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == text
	}
	if !strings.HasPrefix(text, parts[0]) {
		return false
	}
	text = text[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		at := strings.Index(text, part)
		if at < 0 {
			return false
		}
		text = text[at+len(part):]
	}
	return strings.HasSuffix(text, last)
}

// ParseKey reads a public key file in PEM form.
func ParseKey(data []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a public key in PEM form")
	}
	if strings.Contains(block.Type, "PRIVATE") {
		return nil, errors.New("this is a private key; give the public one")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read the public key: %w", err)
	}
	return key, nil
}

func fingerprint(key crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "key"
	}
	sum := sha256.Sum256(der)
	return "key sha256:" + hex.EncodeToString(sum[:])
}

// verify checks a signature of message with any of the key types in use.
func verify(key crypto.PublicKey, message, signature []byte) bool {
	short, medium, long := sha256.Sum256(message), sha512.Sum384(message), sha512.Sum512(message)
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, short[:], signature) ||
			(key.Curve.Params().BitSize == 384 && ecdsa.VerifyASN1(key, medium[:], signature)) ||
			(key.Curve.Params().BitSize == 521 && ecdsa.VerifyASN1(key, long[:], signature))
	case ed25519.PublicKey:
		return ed25519.Verify(key, message, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, short[:], signature) == nil || rsa.VerifyPSS(key, crypto.SHA256, short[:], signature, nil) == nil
	}
	return false
}

// Annotations of a signature layer under a ".sig" tag.
const (
	annotationSignature   = "dev.cosignproject.cosign/signature"
	annotationCertificate = "dev.sigstore.cosign/certificate"
	annotationChain       = "dev.sigstore.cosign/chain"
	annotationBundle      = "dev.sigstore.cosign/bundle"
)

// CheckTag checks a signature from an image's ".sig" tag: the layer's
// payload and annotations, for the image manifest with this digest.
func (c Checker) CheckTag(digest string, payload []byte, annotations map[string]string) Signature {
	who, err := c.checkTag(digest, payload, annotations)
	return finish(KindSignature, who, err)
}

func (c Checker) checkTag(digest string, payload []byte, annotations map[string]string) (signed, error) {
	var statement struct {
		Critical struct {
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(payload, &statement); err != nil {
		return signed{}, errors.New("The signature's statement can't be read.")
	}
	if statement.Critical.Image.Digest != digest {
		return signed{}, errors.New("The signature is for a different image.")
	}
	signature, err := base64.StdEncoding.DecodeString(annotations[annotationSignature])
	if err != nil || len(signature) == 0 {
		return signed{}, errors.New("The signature can't be read.")
	}
	if annotations[annotationCertificate] == "" {
		return c.withKey(payload, signature)
	}
	certificates, err := pemCertificates(annotations[annotationCertificate])
	if err != nil || len(certificates) == 0 {
		return signed{}, errors.New("The signer's certificate can't be read.")
	}
	chain, err := pemCertificates(annotations[annotationChain])
	if err != nil {
		return signed{}, errors.New("The signer's certificate chain can't be read.")
	}
	if !verify(certificates[0].PublicKey, payload, signature) {
		return signed{}, errors.New("The signature doesn't match its certificate: it was changed, or copied from elsewhere.")
	}
	if annotations[annotationBundle] == "" {
		return signed{}, unchecked("The signature has no record in a public log, so when it was made can't be checked.")
	}
	var record struct {
		Promise []byte `json:"SignedEntryTimestamp"`
		Payload struct {
			Body  []byte `json:"body"`
			Time  int64  `json:"integratedTime"`
			Index int64  `json:"logIndex"`
			Log   string `json:"logID"`
		} `json:"Payload"`
	}
	if err := json.Unmarshal([]byte(annotations[annotationBundle]), &record); err != nil {
		return signed{}, errors.New("The signature's log record can't be read.")
	}
	log, err := hex.DecodeString(record.Payload.Log)
	if err != nil {
		return signed{}, errors.New("The signature's log record can't be read.")
	}
	entry := logEntry{Body: record.Payload.Body, Time: record.Payload.Time, Index: record.Payload.Index, Log: log, Promise: record.Promise}
	sum := sha256.Sum256(payload)
	at, err := c.trusted().logged(entry, loggedSignature{hash: sum[:], signature: signature, certificate: certificates[0]}, nil)
	if err != nil {
		return signed{}, err
	}
	return c.trusted().signer(certificates[0], chain, at)
}

// withKey checks a signature made with a key, against the keys given.
func (c Checker) withKey(message, signature []byte) (signed, error) {
	if len(c.Keys) == 0 {
		return signed{}, unchecked("Signed with the publisher's own key. Give their public key to check it.")
	}
	for _, key := range c.Keys {
		if verify(key, message, signature) {
			return signed{signer: fingerprint(key)}, nil
		}
	}
	return signed{}, unchecked("Signed with a key that isn't one you gave.")
}

func pemCertificates(text string) ([]*x509.Certificate, error) {
	var list []*x509.Certificate
	for rest := []byte(text); len(list) < 8; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		list = append(list, certificate)
	}
	return list, nil
}

// number is an integer that JSON may hold as a string, as bundles do.
type number int64

func (n *number) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(bytes.Trim(data, `"`), (*int64)(n))
}

// bundle is a signature attached to an image, with all that checks it.
type bundle struct {
	Material struct {
		Certificate *rawBytes `json:"certificate"`
		Chain       struct {
			Certificates []rawBytes `json:"certificates"`
		} `json:"x509CertificateChain"`
		PublicKey *struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
		Entries []struct {
			Index number `json:"logIndex"`
			Log   struct {
				ID []byte `json:"keyId"`
			} `json:"logId"`
			Time    number `json:"integratedTime"`
			Promise struct {
				Signature []byte `json:"signedEntryTimestamp"`
			} `json:"inclusionPromise"`
			Proof *inclusionProof `json:"inclusionProof"`
			Body  []byte          `json:"canonicalizedBody"`
		} `json:"tlogEntries"`
		Timestamps struct {
			List []struct {
				Token []byte `json:"signedTimestamp"`
			} `json:"rfc3161Timestamps"`
		} `json:"timestampVerificationData"`
	} `json:"verificationMaterial"`
	Envelope *struct {
		Payload    []byte `json:"payload"`
		Type       string `json:"payloadType"`
		Signatures []struct {
			Signature []byte `json:"sig"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

type rawBytes struct {
	Bytes []byte `json:"rawBytes"`
}

// CheckBundle checks a bundle attached to the image manifest with this
// digest. ok is false for a statement that isn't a signature: a list of
// contents, or the result of a scan.
func (c Checker) CheckBundle(digest string, data []byte) (signature Signature, ok bool) {
	kind := KindSignature
	var b bundle
	if err := json.Unmarshal(data, &b); err != nil || b.Envelope == nil || len(b.Envelope.Signatures) != 1 {
		return finish(kind, signed{}, unchecked("The attached signature isn't in a form DeaconGuard reads.")), true
	}
	var statement struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Type string `json:"predicateType"`
	}
	if b.Envelope.Type != "application/vnd.in-toto+json" || json.Unmarshal(b.Envelope.Payload, &statement) != nil {
		return finish(kind, signed{}, unchecked("The attached signature isn't in a form DeaconGuard reads.")), true
	}
	switch {
	case strings.HasPrefix(statement.Type, "https://slsa.dev/provenance/"):
		kind = KindProvenance
	case statement.Type != "https://sigstore.dev/cosign/sign/v1":
		return Signature{}, false
	}
	named := false
	for _, subject := range statement.Subject {
		named = named || "sha256:"+subject.Digest["sha256"] == digest
	}
	if !named {
		return finish(kind, signed{}, errors.New("The signature is for a different image.")), true
	}
	who, err := c.checkBundle(b)
	return finish(kind, who, err), true
}

func (c Checker) checkBundle(b bundle) (signed, error) {
	signature := b.Envelope.Signatures[0].Signature
	// What is signed is the payload with its type and both lengths before it.
	message := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(b.Envelope.Type), b.Envelope.Type, len(b.Envelope.Payload))
	message = append(message, b.Envelope.Payload...)
	raw := b.Material.Chain.Certificates
	if b.Material.Certificate != nil {
		raw = []rawBytes{*b.Material.Certificate}
	}
	if len(raw) == 0 {
		return c.withKey(message, signature)
	}
	var certificates []*x509.Certificate
	for _, item := range raw[:min(len(raw), 8)] {
		certificate, err := x509.ParseCertificate(item.Bytes)
		if err != nil {
			return signed{}, errors.New("The signer's certificate can't be read.")
		}
		certificates = append(certificates, certificate)
	}
	if !verify(certificates[0].PublicKey, message, signature) {
		return signed{}, errors.New("The signature doesn't match its certificate: it was changed, or copied from elsewhere.")
	}
	if len(b.Material.Entries) == 0 {
		return signed{}, unchecked("The signature has no record in a public log, so when it was made can't be checked.")
	}
	item := b.Material.Entries[0]
	entry := logEntry{Body: item.Body, Time: int64(item.Time), Index: int64(item.Index), Log: item.Log.ID, Promise: item.Promise.Signature, Proof: item.Proof}
	var tokens [][]byte
	for _, token := range b.Material.Timestamps.List[:min(len(b.Material.Timestamps.List), 4)] {
		tokens = append(tokens, token.Token)
	}
	sum := sha256.Sum256(b.Envelope.Payload)
	at, err := c.trusted().logged(entry, loggedSignature{hash: sum[:], signature: signature, certificate: certificates[0]}, tokens)
	if err != nil {
		return signed{}, err
	}
	return c.trusted().signer(certificates[0], certificates[1:], at)
}
