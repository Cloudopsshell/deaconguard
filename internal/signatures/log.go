package signatures

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"
	"time"
)

// logEntry is a signature's record in a public log. The log shows it has
// the record with a promise it signed, which also says when, or with a proof
// that the record is in the tree it signed.
type logEntry struct {
	Body    []byte
	Time    int64
	Index   int64
	Log     []byte // the ID of the log's key
	Promise []byte
	Proof   *inclusionProof
}

type inclusionProof struct {
	Index      number   `json:"logIndex"`
	Root       []byte   `json:"rootHash"`
	Size       number   `json:"treeSize"`
	Hashes     [][]byte `json:"hashes"`
	Checkpoint struct {
		Envelope string `json:"envelope"`
	} `json:"checkpoint"`
}

// loggedSignature is the signature a record must be of.
type loggedSignature struct {
	hash        []byte // SHA-256 of what is signed
	signature   []byte
	certificate *x509.Certificate
}

var (
	errLog      = errors.New("The public log's record of the signature isn't right.")
	errOther    = errors.New("The public log's record is of a different signature.")
	errNoTime   = unchecked("Nothing DeaconGuard can check says when the signature was made.")
	errNewKind  = unchecked("The public log's record of the signature is of a kind DeaconGuard doesn't read.")
	errNewerLog = unchecked("The signature is recorded in a log this DeaconGuard version doesn't know. A newer version may.")
)

// logged checks that a known log has a record of the signature, and returns
// when it was made. The time comes from the log's promise, or else from a
// timestamp: a proof alone doesn't cover it.
func (t *trust) logged(entry logEntry, want loggedSignature, timestamps [][]byte) (time.Time, error) {
	if len(entry.Log) != 32 {
		return time.Time{}, errLog
	}
	key, known := t.logs[[32]byte(entry.Log)]
	if !known {
		return time.Time{}, errNewerLog
	}
	switch known, same := recordOf(entry.Body, want); {
	case !known:
		return time.Time{}, errNewKind
	case !same:
		return time.Time{}, errOther
	}
	if len(entry.Promise) > 0 {
		// The log signs these four fields as JSON, in this order.
		message, err := json.Marshal(struct {
			Body  []byte `json:"body"`
			Time  int64  `json:"integratedTime"`
			Log   string `json:"logID"`
			Index int64  `json:"logIndex"`
		}{entry.Body, entry.Time, hex.EncodeToString(entry.Log), entry.Index})
		if err != nil || !verify(key, message, entry.Promise) {
			return time.Time{}, errLog
		}
		return time.Unix(entry.Time, 0), nil
	}
	if entry.Proof == nil || !entry.Proof.check(entry.Body, key) {
		return time.Time{}, errLog
	}
	for _, token := range timestamps {
		if at, err := t.timestamp(token, want.signature); err == nil {
			return at, nil
		}
	}
	return time.Time{}, errNoTime
}

// recordOf reports whether a log record is of a kind it reads, and of this
// signature: the same hash, signature and certificate.
func recordOf(body []byte, want loggedSignature) (known, same bool) {
	type verifier struct {
		Certificate rawBytes `json:"x509Certificate"`
	}
	type digest struct {
		Digest []byte `json:"digest"`
	}
	var record struct {
		Kind string `json:"kind"`
		Spec struct {
			// hashedrekord 0.0.1
			Data struct {
				Hash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
			Signature struct {
				Content []byte `json:"content"`
				Key     struct {
					Content []byte `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
			// dsse 0.0.1
			PayloadHash struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"payloadHash"`
			Signatures []struct {
				Signature []byte `json:"signature"`
				Verifier  []byte `json:"verifier"`
			} `json:"signatures"`
			// 0.0.2 of both, in the logs that started in 2025
			DSSE *struct {
				PayloadHash digest `json:"payloadHash"`
				Signatures  []struct {
					Content  []byte   `json:"content"`
					Verifier verifier `json:"verifier"`
				} `json:"signatures"`
			} `json:"dsseV002"`
			Hashed *struct {
				Data      digest `json:"data"`
				Signature struct {
					Content  []byte   `json:"content"`
					Verifier verifier `json:"verifier"`
				} `json:"signature"`
			} `json:"hashedRekordV002"`
		} `json:"spec"`
	}
	if json.Unmarshal(body, &record) != nil {
		return false, false
	}
	matches := func(hash, signature, certificate []byte) bool {
		return bytes.Equal(hash, want.hash) && bytes.Equal(signature, want.signature) && bytes.Equal(certificate, want.certificate.Raw)
	}
	fromPEM := func(text []byte) []byte {
		block, _ := pem.Decode(text)
		if block == nil {
			return nil
		}
		return block.Bytes
	}
	spec := record.Spec
	switch {
	case spec.DSSE != nil && len(spec.DSSE.Signatures) == 1:
		s := spec.DSSE.Signatures[0]
		return true, matches(spec.DSSE.PayloadHash.Digest, s.Content, s.Verifier.Certificate.Bytes)
	case spec.Hashed != nil:
		return true, matches(spec.Hashed.Data.Digest, spec.Hashed.Signature.Content, spec.Hashed.Signature.Verifier.Certificate.Bytes)
	case record.Kind == "hashedrekord":
		hash, err := hex.DecodeString(spec.Data.Hash.Value)
		return true, err == nil && spec.Data.Hash.Algorithm == "sha256" && matches(hash, spec.Signature.Content, fromPEM(spec.Signature.Key.Content))
	case record.Kind == "dsse" && len(spec.Signatures) == 1:
		hash, err := hex.DecodeString(spec.PayloadHash.Value)
		return true, err == nil && spec.PayloadHash.Algorithm == "sha256" && matches(hash, spec.Signatures[0].Signature, fromPEM(spec.Signatures[0].Verifier))
	}
	return false, false
}

// check reports whether the record is in the tree the log signed: hashing it
// with the hashes beside its path, as RFC 6962 lays the tree out, gives the
// root in the log's signed checkpoint.
func (p *inclusionProof) check(body []byte, key crypto.PublicKey) bool {
	index, size := uint64(p.Index), uint64(p.Size)
	if p.Index < 0 || p.Size <= 0 || index >= size || len(p.Hashes) > 64 {
		return false
	}
	join := func(left, right []byte) []byte {
		sum := sha256.Sum256(bytes.Join([][]byte{{1}, left, right}, nil))
		return sum[:]
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	hash, last := leaf[:], size-1
	for _, sibling := range p.Hashes {
		if last == 0 {
			return false
		}
		if index&1 == 1 || index == last {
			hash = join(sibling, hash)
			for index&1 == 0 && index != 0 {
				index, last = index>>1, last>>1
			}
		} else {
			hash = join(hash, sibling)
		}
		index, last = index>>1, last>>1
	}
	if last != 0 || !bytes.Equal(hash, p.Root) {
		return false
	}
	// A checkpoint is the log's name, the tree's size and its root, a line
	// each, then an empty line and a line per signature.
	text, signatures, found := strings.Cut(p.Checkpoint.Envelope, "\n\n")
	lines := strings.Split(text, "\n")
	if !found || len(lines) < 3 || lines[1] != strconv.FormatUint(size, 10) || lines[2] != base64.StdEncoding.EncodeToString(hash) {
		return false
	}
	for _, line := range strings.Split(signatures, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "—" {
			continue
		}
		// Four bytes to tell the key, then the signature.
		signature, err := base64.StdEncoding.DecodeString(fields[2])
		if err == nil && len(signature) > 4 && verify(key, []byte(text+"\n"), signature[4:]) {
			return true
		}
	}
	return false
}

// certificateLogged reports whether a certificate carries a known log's
// word that it was recorded, so that no certificate is given out in secret.
func (t *trust) certificateLogged(certificate, issuer *x509.Certificate) (known, right bool) {
	list, rest, found := withoutLogExtension(certificate)
	if !found || len(list) < 2 {
		return false, false
	}
	issuerKey := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	for list = list[2:]; len(list) >= 2; {
		length := int(binary.BigEndian.Uint16(list))
		if len(list) < 2+length {
			return known, false
		}
		item := list[2 : 2+length]
		list = list[2+length:]
		// Version 1, the log's ID, a time, extensions, then the signature
		// with its algorithm and length before it.
		if len(item) < 43 || item[0] != 0 {
			continue
		}
		key, ok := t.certificateLogs[[32]byte(item[1:33])]
		if !ok {
			continue
		}
		known = true
		at, after := item[33:41], item[41:]
		extensions := int(binary.BigEndian.Uint16(after))
		if len(after) < 2+extensions+4 {
			continue
		}
		extra, signature := after[:2+extensions], after[2+extensions+4:]
		message := bytes.Join([][]byte{{0, 0}, at, {0, 1}, issuerKey[:], {byte(len(rest) >> 16), byte(len(rest) >> 8), byte(len(rest))}, rest, extra}, nil)
		if verify(key, message, signature) {
			return true, true
		}
	}
	return known, false
}
