package signatures

import (
	"bytes"
	"crypto"
	_ "crypto/sha256" // the hashes timestamps use
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

var (
	oidAlternativeName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidLogExtension    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	// Who the signer signed in with: the first as plain text, the second,
	// which replaces it, as a DER string.
	oidIssuer     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerText = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTimestamp  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidDigest     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// signer checks that the authority gave out the certificate, that it was
// valid when the signature was made, and that it was logged; and returns who
// it names.
func (t *trust) signer(certificate *x509.Certificate, chain []*x509.Certificate, at time.Time) (signed, error) {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range t.roots {
		roots.AddCert(root)
	}
	for _, item := range append(append([]*x509.Certificate{}, t.intermediates...), chain...) {
		intermediates.AddCert(item)
	}
	who := signed{signer: name(certificate), issuer: signedInWith(certificate), at: at}
	if who.signer != "" {
		// Go leaves a name of a kind it doesn't know for the caller to
		// check, which name does.
		kept := certificate.UnhandledCriticalExtensions[:0:0]
		for _, id := range certificate.UnhandledCriticalExtensions {
			if !id.Equal(oidAlternativeName) {
				kept = append(kept, id)
			}
		}
		certificate.UnhandledCriticalExtensions = kept
	}
	chains, err := certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return signed{}, unchecked("The signer's certificate is from an authority DeaconGuard doesn't know, such as a company's own.")
		}
		return signed{}, errors.New("The signer's certificate wasn't valid when the signature was made.")
	}
	if len(chains[0]) < 2 || who.signer == "" {
		return signed{}, errors.New("The signer's certificate doesn't say who signed.")
	}
	known, right := t.certificateLogged(certificate, chains[0][1])
	switch {
	case !known:
		return signed{}, unchecked("The signer's certificate isn't recorded in a log this DeaconGuard version knows.")
	case !right:
		return signed{}, errors.New("The signer's certificate has a wrong log record.")
	}
	return who, nil
}

// name is who a certificate was given to: a workflow's address, an email
// address, or another name.
func name(certificate *x509.Certificate) string {
	switch {
	case len(certificate.URIs) > 0:
		return certificate.URIs[0].String()
	case len(certificate.EmailAddresses) > 0:
		return certificate.EmailAddresses[0]
	}
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(oidAlternativeName) {
			continue
		}
		var names []asn1.RawValue
		if rest, err := asn1.Unmarshal(extension.Value, &names); err != nil || len(rest) > 0 || len(names) != 1 || names[0].Tag != 0 {
			return ""
		}
		// otherName: the kind of name, and its text.
		var kind asn1.ObjectIdentifier
		after, err := asn1.Unmarshal(names[0].Bytes, &kind)
		if err != nil {
			return ""
		}
		var wrapped asn1.RawValue
		var text string
		if _, err := asn1.Unmarshal(after, &wrapped); err != nil {
			return ""
		}
		if _, err := asn1.Unmarshal(wrapped.Bytes, &text); err != nil {
			return ""
		}
		return text
	}
	return ""
}

func signedInWith(certificate *x509.Certificate) string {
	plain := ""
	for _, extension := range certificate.Extensions {
		switch {
		case extension.Id.Equal(oidIssuerText):
			var text string
			if _, err := asn1.Unmarshal(extension.Value, &text); err == nil {
				return text
			}
		case extension.Id.Equal(oidIssuer):
			plain = string(extension.Value)
		}
	}
	return plain
}

// withoutLogExtension returns the log records in a certificate, and the part
// of it the authority signs without them: what the logs signed, before there
// were records to add.
func withoutLogExtension(certificate *x509.Certificate) (list, body []byte, found bool) {
	var whole asn1.RawValue
	if _, err := asn1.Unmarshal(certificate.RawTBSCertificate, &whole); err != nil {
		return nil, nil, false
	}
	var fields []byte
	for rest := whole.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return nil, nil, false
		}
		if field.Class != asn1.ClassContextSpecific || field.Tag != 3 {
			fields = append(fields, field.FullBytes...)
			continue
		}
		var extensions []asn1.RawValue
		if _, err := asn1.Unmarshal(field.Bytes, &extensions); err != nil {
			return nil, nil, false
		}
		var kept []byte
		for _, extension := range extensions {
			var id asn1.ObjectIdentifier
			after, err := asn1.Unmarshal(extension.Bytes, &id)
			if err != nil {
				return nil, nil, false
			}
			if !id.Equal(oidLogExtension) {
				kept = append(kept, extension.FullBytes...)
				continue
			}
			var value []byte
			if _, err := asn1.Unmarshal(after, &value); err != nil {
				return nil, nil, false
			}
			if _, err := asn1.Unmarshal(value, &list); err != nil {
				return nil, nil, false
			}
			found = true
		}
		sequence := wrap(asn1.ClassUniversal, asn1.TagSequence, kept)
		fields = append(fields, wrap(asn1.ClassContextSpecific, 3, sequence)...)
	}
	return list, wrap(asn1.ClassUniversal, asn1.TagSequence, fields), found
}

func wrap(class, tag int, content []byte) []byte {
	encoded, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: content})
	if err != nil {
		return nil
	}
	return encoded
}

// timestamp checks an RFC 3161 timestamp of signature by a known timestamp
// authority, and returns its time.
func (t *trust) timestamp(token, signature []byte) (time.Time, error) {
	wrong := errors.New("The signature's timestamp isn't right.")
	type contentInfo struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	var response struct {
		Status asn1.RawValue
		Token  contentInfo
	}
	if rest, err := asn1.Unmarshal(token, &response); err != nil || len(rest) > 0 || !response.Token.Type.Equal(oidSignedData) {
		return time.Time{}, wrong
	}
	type algorithm struct {
		ID         asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	var data struct {
		Version      int
		Algorithms   asn1.RawValue
		Content      contentInfo
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
		Revoked      asn1.RawValue `asn1:"optional,tag:1"`
		Signers      []struct {
			Version    int
			Who        asn1.RawValue
			Hash       algorithm
			Attributes asn1.RawValue `asn1:"optional,tag:0"`
			Algorithm  algorithm
			Signature  []byte
			Unsigned   asn1.RawValue `asn1:"optional,tag:1"`
		} `asn1:"set"`
	}
	if _, err := asn1.Unmarshal(response.Token.Content.Bytes, &data); err != nil {
		return time.Time{}, wrong
	}
	if !data.Content.Type.Equal(oidTimestamp) || len(data.Signers) != 1 {
		return time.Time{}, wrong
	}
	var content []byte
	if _, err := asn1.Unmarshal(data.Content.Content.Bytes, &content); err != nil {
		return time.Time{}, wrong
	}
	signer := data.Signers[0]
	// The signature covers the attributes, as a set, and an attribute
	// covers the content.
	if len(signer.Attributes.FullBytes) == 0 || !bytes.Equal(attribute(signer.Attributes.Bytes, oidDigest), sumWith(signer.Hash.ID, content)) {
		return time.Time{}, wrong
	}
	attributes := append([]byte{0x31}, signer.Attributes.FullBytes[1:]...)
	var info struct {
		Version int
		Policy  asn1.ObjectIdentifier
		Imprint struct {
			Hash  algorithm
			Value []byte
		}
		Serial *big.Int
		Time   time.Time `asn1:"generalized"`
	}
	if _, err := asn1.Unmarshal(content, &info); err != nil {
		return time.Time{}, wrong
	}
	sum := sumWith(info.Imprint.Hash.ID, signature)
	if sum == nil || !bytes.Equal(sum, info.Imprint.Value) {
		return time.Time{}, wrong
	}
	for _, authority := range t.timestamps {
		valid := !info.Time.Before(authority.from) && !info.Time.After(authority.certificate.NotAfter)
		if valid && verify(authority.certificate.PublicKey, attributes, signer.Signature) {
			return info.Time, nil
		}
	}
	return time.Time{}, wrong
}

// attribute is the value of one signed attribute that holds bytes.
func attribute(list []byte, id asn1.ObjectIdentifier) []byte {
	for len(list) > 0 {
		var item struct {
			ID     asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		rest, err := asn1.Unmarshal(list, &item)
		if err != nil {
			return nil
		}
		if item.ID.Equal(id) && len(item.Values) == 1 {
			return item.Values[0].Bytes
		}
		list = rest
	}
	return nil
}

func sumWith(id asn1.ObjectIdentifier, message []byte) []byte {
	var hash crypto.Hash
	switch {
	case id.Equal(oidSHA256):
		hash = crypto.SHA256
	case id.Equal(oidSHA384):
		hash = crypto.SHA384
	case id.Equal(oidSHA512):
		hash = crypto.SHA512
	default:
		return nil
	}
	h := hash.New()
	h.Write(message)
	return h.Sum(nil)
}
