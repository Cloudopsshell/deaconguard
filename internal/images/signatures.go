package images

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"deaconguard/internal/signatures"
)

// Limits of reading an image's signatures, which anyone who can push to the
// repository can add to.
const (
	maxSignatures     = 10
	maxSignatureBytes = 1 << 20
	signatureTimeout  = time.Minute
)

const (
	mediaBundle   = "application/vnd.dev.sigstore.bundle"
	mediaNotation = "application/vnd.cncf.notary.signature"
)

type signatureLayer struct {
	Descriptor
	Annotations map[string]string `json:"annotations"`
}

// Signatures reads the signatures the registry has for an image and checks
// them. It asks for a few small files, and downloads no layer. An image
// whose signatures can't be read is Unknown, not Unsigned.
func (c *Client) Signatures(ctx context.Context, image Resolved, checker signatures.Checker) signatures.Result {
	ctx, cancel := context.WithTimeout(ctx, signatureTimeout)
	defer cancel()
	// What a tag points to is what publishers sign: for a multi-platform
	// image, the index, which names each platform's image by its digest.
	digests := []string{image.TagDigest}
	if image.Digest != image.TagDigest {
		digests = append(digests, image.Digest)
	}
	for _, digest := range digests {
		list, err := c.signaturesOf(ctx, image.Reference, digest, checker)
		if err != nil {
			return signatures.Result{State: signatures.Unknown, Detail: "Could not read the image's signatures: " + err.Error()}
		}
		if len(list) > 0 {
			return signatures.Summarize(list)
		}
	}
	return signatures.Summarize(nil)
}

func (c *Client) signaturesOf(ctx context.Context, ref Reference, digest string, checker signatures.Checker) ([]signatures.Signature, error) {
	if !digestPattern.MatchString(digest) {
		return nil, fmt.Errorf("unsupported digest %q", digest)
	}
	tag := strings.Replace(digest, ":", "-", 1)
	list := []signatures.Signature{}
	body, err := c.optionalManifest(ctx, ref, tag+".sig")
	if err != nil {
		return nil, err
	}
	if body != nil {
		var m struct {
			Layers []signatureLayer `json:"layers"`
		}
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, fmt.Errorf("the signature's manifest: %w", err)
		}
		for _, layer := range m.Layers[:min(len(m.Layers), maxSignatures)] {
			payload, err := c.smallBlob(ctx, ref, layer.Descriptor)
			if err != nil {
				return nil, err
			}
			list = append(list, checker.CheckTag(digest, payload, layer.Annotations))
		}
	}
	attached, err := c.attached(ctx, ref, digest, tag)
	if err != nil {
		return nil, err
	}
	read := 0
	for _, item := range attached {
		switch {
		case item.ArtifactType == mediaNotation:
			list = append(list, signatures.Signature{State: signatures.Unchecked, Kind: signatures.KindSignature,
				Detail: "Signed with Notation, which DeaconGuard doesn't check yet."})
		case strings.HasPrefix(item.ArtifactType, mediaBundle) && read < maxSignatures:
			read++
			body, _, _, err := c.getManifest(ctx, ref, item.Digest)
			if err != nil {
				return nil, err
			}
			var m manifest
			if err := json.Unmarshal(body, &m); err != nil || len(m.Layers) != 1 {
				continue
			}
			data, err := c.smallBlob(ctx, ref, m.Layers[0])
			if err != nil {
				return nil, err
			}
			if signature, ok := checker.CheckBundle(digest, data); ok {
				list = append(list, signature)
			}
		}
	}
	return list[:min(len(list), 2*maxSignatures)], nil
}

type attachment struct {
	ArtifactType string `json:"artifactType"`
	Digest       string `json:"digest"`
}

// attached lists what is attached to a manifest: with the referrers API, or
// on a registry without it, from the index kept under a tag.
func (c *Client) attached(ctx context.Context, ref Reference, digest, tag string) ([]attachment, error) {
	var body []byte
	response, err := c.get(ctx, ref, "/referrers/"+digest, mediaOCIIndex)
	if err == nil {
		body, err = io.ReadAll(io.LimitReader(response.Body, maxManifestBytes))
		response.Body.Close()
	}
	var index struct {
		Manifests []attachment `json:"manifests"`
	}
	if err == nil && json.Unmarshal(body, &index) == nil {
		return index.Manifests, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Registries without it answer in different ways; the tag tells.
	if body, err = c.optionalManifest(ctx, ref, tag); err != nil || body == nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, fmt.Errorf("the list of signatures: %w", err)
	}
	return index.Manifests, nil
}

// optionalManifest reads a tag's manifest, or nil if there is no such tag.
// It asks with HEAD first, which Docker Hub doesn't count against its pull
// limits: most images have no signature.
func (c *Client) optionalManifest(ctx context.Context, ref Reference, tag string) ([]byte, error) {
	response, err := c.request(ctx, http.MethodHead, ref, "/manifests/"+tag, manifestTypes)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	body, _, _, err := c.getManifest(ctx, ref, tag)
	return body, err
}

func (c *Client) smallBlob(ctx context.Context, ref Reference, layer Descriptor) ([]byte, error) {
	if layer.Size > maxSignatureBytes {
		return nil, errors.New("a signature is larger than 1 MB")
	}
	blob, err := c.Blob(ctx, ref, layer)
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	data, err := io.ReadAll(io.LimitReader(blob, maxSignatureBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSignatureBytes {
		return nil, errors.New("a signature is larger than 1 MB")
	}
	return data, nil
}
