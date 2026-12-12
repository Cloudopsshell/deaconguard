package images

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"deaconguard/internal/signatures"
)

func TestSignatures(t *testing.T) {
	registry, server := newFakeRegistry(t, [][]byte{layer(t, tarFile{name: "a", body: "a"})})
	defer server.Close()
	client, ref := testClient(server, "robot", "pw")
	resolved, err := client.Resolve(context.Background(), ref, "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	check := func() signatures.Result {
		return client.Signatures(context.Background(), resolved, signatures.Checker{})
	}
	before := registry.heads
	if got := check(); got.State != signatures.Unsigned {
		t.Fatalf("no signature: %+v", got)
	}
	if registry.heads != before {
		t.Errorf("an unsigned image had manifests read")
	}

	put := func(tag string, value any) string {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		registry.manifests[tag], registry.types[tag] = body, mediaOCIManifest
		registry.manifests[digestOf(body)], registry.types[digestOf(body)] = body, mediaOCIManifest
		return digestOf(body)
	}
	blob := func(data []byte) map[string]any {
		registry.blobs[digestOf(data)] = data
		return map[string]any{"digest": digestOf(data), "size": len(data)}
	}
	dashed := func(digest string) string { return strings.Replace(digest, ":", "-", 1) }

	// DeaconGuard's own image: a real signature, under the tag for its digest.
	data, err := os.ReadFile("../signatures/testdata/deaconguard-1.42.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var own struct {
		Digest, Payload string
		Annotations     map[string]string
	}
	if err := json.Unmarshal(data, &own); err != nil {
		t.Fatal(err)
	}
	signed := blob([]byte(own.Payload))
	signed["annotations"] = own.Annotations
	put(dashed(own.Digest)+".sig", map[string]any{"layers": []any{signed}})
	image := Resolved{Reference: ref, TagDigest: own.Digest, Digest: resolved.Digest}
	if got := client.Signatures(context.Background(), image, signatures.Checker{}); got.State != signatures.Verified || !got.SignedBy("https://github.com/Cloudopsshell/deaconguard/*") {
		t.Fatalf("own image: %+v", got)
	}

	// The same signature copied beside another image proves nothing. It is
	// beside the platform's image here, which is read when the index has none.
	put(dashed(resolved.Digest)+".sig", map[string]any{"layers": []any{signed}})
	if got := check(); got.State != signatures.Invalid {
		t.Fatalf("a copied signature: %+v", got)
	}

	// Attached signatures, from the tag a registry without the referrers API
	// keeps the list under.
	bundle := blob([]byte(`{"dsseEnvelope":{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AA=="}]}}`))
	contents := put("contents", map[string]any{"layers": []any{bundle}})
	index := func(items ...any) { put(dashed(resolved.TagDigest), map[string]any{"manifests": items}) }
	index(map[string]any{"artifactType": "application/vnd.cncf.notary.signature", "digest": contents},
		map[string]any{"artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json", "digest": contents},
		map[string]any{"artifactType": "application/spdx+json", "digest": contents})
	if got := check(); got.State != signatures.Unchecked || len(got.Signatures) != 1 || !strings.Contains(got.Detail, "Notation") {
		t.Fatalf("a Notation signature and a statement that isn't one: %+v", got)
	}

	// Reading stops at a limit, and a size the registry lies about.
	many := make([]any, 500)
	for at := range many {
		many[at] = signed
	}
	put(dashed(resolved.TagDigest)+".sig", map[string]any{"layers": many})
	if got := check(); len(got.Signatures) > 2*maxSignatures {
		t.Fatalf("read %d signatures", len(got.Signatures))
	}
	large := blob(make([]byte, maxSignatureBytes+1))
	large["size"] = 10
	put(dashed(resolved.TagDigest)+".sig", map[string]any{"layers": []any{large}})
	if got := check(); got.State != signatures.Unknown || !strings.Contains(got.Detail, "larger than 1 MB") {
		t.Fatalf("a large signature: %+v", got)
	}

	// A registry that fails leaves it unknown, never unsigned.
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusBadGateway) })
	if got := check(); got.State != signatures.Unknown {
		t.Fatalf("a failing registry: %+v", got)
	}
}
