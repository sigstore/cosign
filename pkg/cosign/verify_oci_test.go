// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cosign

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"

	"github.com/sigstore/cosign/v4/internal/ui"
	ociremote "github.com/sigstore/cosign/v4/pkg/oci/remote"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
)

//go:embed testdata/oci-attestation.sigstore.json
var testAttestation []byte

//go:embed testdata/trusted_root_pgi.json
var testTrustedRootPGI []byte

func TestGetBundles_Empty(t *testing.T) {
	r := registry.New(registry.WithReferrersSupport(true))
	s := httptest.NewServer(r)
	defer s.Close()

	u, err := url.Parse(s.URL)
	assert.NoError(t, err)

	ref, err := name.ParseReference(fmt.Sprintf("%s/repo:tag", u.Host))
	assert.NoError(t, err)

	// If tag doesn't exist, should return ErrImageTagNotFound
	bundles, hash, err := GetBundles(context.Background(), ref, []ociremote.Option{})
	imgTagNotFound := &ErrImageTagNotFound{}
	assert.ErrorAs(t, err, &imgTagNotFound)
	assert.Len(t, bundles, 0)
	assert.Nil(t, hash)

	// Write an image
	img, err := random.Image(10, 10)
	assert.NoError(t, err)
	assert.NoError(t, remote.Write(ref, img))

	// Check that no matching attestation error is returned
	bundles, hash, err = GetBundles(context.Background(), ref, []ociremote.Option{})
	var noMatchErr *ErrNoMatchingAttestations
	assert.ErrorAs(t, err, &noMatchErr)
	assert.Len(t, bundles, 0)
	assert.Nil(t, hash)

	// Get digest from tag
	desc, err := remote.Head(ref)
	assert.NoError(t, err)
	digestRef := ref.Context().Digest(desc.Digest.String())

	// Write invalid attestation
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, []byte("invalid"), "foo/bar")
	assert.NoError(t, err)

	// Should still return no matching attestation error, as it failed to parse the bundle
	bundles, hash, err = GetBundles(context.Background(), ref, []ociremote.Option{})
	assert.ErrorAs(t, err, &noMatchErr)
	assert.Len(t, bundles, 0)
	assert.Nil(t, hash)
}

func TestGetBundles_Valid(t *testing.T) {
	r := registry.New(registry.WithReferrersSupport(true))
	s := httptest.NewServer(r)
	defer s.Close()

	u, err := url.Parse(s.URL)
	assert.NoError(t, err)

	ref, err := name.ParseReference(fmt.Sprintf("%s/repo:tag", u.Host))
	assert.NoError(t, err)

	// Test data uses empty image
	assert.NoError(t, remote.Write(ref, empty.Image))

	// Get digest from tag
	desc, err := remote.Head(ref)
	assert.NoError(t, err)
	digestRef := ref.Context().Digest(desc.Digest.String())

	// Write valid test attestation
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, testAttestation, "https://cosign.sigstore.dev/attestation/v1")
	assert.NoError(t, err)

	// Retrieve the attestation
	bundles, hash, err := GetBundles(context.Background(), ref, []ociremote.Option{})
	assert.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)

	// Compare the output to the test data
	expected := sgbundle.Bundle{}
	err = expected.UnmarshalJSON(testAttestation)
	assert.NoError(t, err)
	if !proto.Equal(bundles[0].Bundle, &expected) {
		t.Errorf("got %v, want %v", bundles[0].Bundle, &expected)
	}
}

func TestGetBundles_WithTargetRepository(t *testing.T) {
	r := registry.New(registry.WithReferrersSupport(true))
	s := httptest.NewServer(r)
	defer s.Close()

	u, err := url.Parse(s.URL)
	assert.NoError(t, err)
	host := u.Host

	sourceRef, err := name.ParseReference(fmt.Sprintf("%s/source-repo:tag", host))
	assert.NoError(t, err)

	targetRepo, err := name.NewRepository(fmt.Sprintf("%s/target-repo", host))
	assert.NoError(t, err)

	// Write the source image.
	assert.NoError(t, remote.Write(sourceRef, empty.Image))

	// Get the source image digest.
	desc, err := remote.Head(sourceRef)
	assert.NoError(t, err)

	// Write the attestation referrer into the target repo.
	// Pass the source digest as subject (so WriteReferrer can HEAD it) and
	// WithTargetRepository so the referrer manifest is stored in target-repo.
	sourceDigestRef := sourceRef.Context().Digest(desc.Digest.String())
	err = ociremote.WriteAttestationNewBundleFormat(sourceDigestRef, testAttestation, "https://cosign.sigstore.dev/attestation/v1",
		ociremote.WithTargetRepository(targetRepo),
	)
	assert.NoError(t, err)

	// Without WithTargetRepository, the bundle is not found in the source repo.
	bundles, hash, err := GetBundles(context.Background(), sourceRef, []ociremote.Option{})
	var noMatchErr *ErrNoMatchingAttestations
	assert.ErrorAs(t, err, &noMatchErr)
	assert.Len(t, bundles, 0)
	assert.Nil(t, hash)

	// With WithTargetRepository, the bundle is found in the target repo.
	bundles, hash, err = GetBundles(context.Background(), sourceRef, []ociremote.Option{
		ociremote.WithTargetRepository(targetRepo),
	})
	assert.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)

	expected := sgbundle.Bundle{}
	err = expected.UnmarshalJSON(testAttestation)
	assert.NoError(t, err)
	if !proto.Equal(bundles[0].Bundle, &expected) {
		t.Errorf("got %v, want %v", bundles[0].Bundle, &expected)
	}

	// Also test a non-loopback HTTP target repository (e.g. registry.local:5000)
	// where name.Insecure is required on the target repository and must be
	// preserved by GetBundles even when nameOpts is omitted.
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		reqClone := req.Clone(req.Context())
		reqClone.URL.Host = host
		reqClone.Host = host
		return http.DefaultTransport.RoundTrip(reqClone)
	})
	httpTargetRepo, err := name.NewRepository("registry.local:5000/http-target-repo", name.Insecure)
	assert.NoError(t, err)
	err = ociremote.WriteAttestationNewBundleFormat(sourceDigestRef, testAttestation, "https://cosign.sigstore.dev/attestation/v1",
		ociremote.WithTargetRepository(httpTargetRepo),
		ociremote.WithNameOptions(name.Insecure),
		ociremote.WithRemoteOptions(remote.WithTransport(rt)),
	)
	assert.NoError(t, err)

	// Without nameOpts, GetBundles preserves httpTargetRepo's Insecure scheme via bundleRepo.Digest().
	bundles, hash, err = GetBundles(context.Background(), sourceRef, []ociremote.Option{
		ociremote.WithTargetRepository(httpTargetRepo),
		ociremote.WithRemoteOptions(remote.WithTransport(rt)),
	})
	assert.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)
	if !proto.Equal(bundles[0].Bundle, &expected) {
		t.Errorf("got %v, want %v", bundles[0].Bundle, &expected)
	}

	// With name.Insecure passed in nameOpts, GetBundles parses bundleRepo@digest with nameOpts.
	bundles, hash, err = GetBundles(context.Background(), sourceRef, []ociremote.Option{
		ociremote.WithTargetRepository(httpTargetRepo),
		ociremote.WithRemoteOptions(remote.WithTransport(rt)),
	}, name.Insecure)
	assert.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)
	if !proto.Equal(bundles[0].Bundle, &expected) {
		t.Errorf("got %v, want %v", bundles[0].Bundle, &expected)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newReferrerTestRegistry(t *testing.T) (name.Reference, name.Digest) {
	t.Helper()
	r := registry.New(registry.WithReferrersSupport(true))
	s := httptest.NewServer(r)
	t.Cleanup(s.Close)

	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatalf("parse registry url: %v", err)
	}
	ref, err := name.ParseReference(fmt.Sprintf("%s/repo:tag", u.Host))
	if err != nil {
		t.Fatalf("parse reference: %v", err)
	}
	if err := remote.Write(ref, empty.Image); err != nil {
		t.Fatalf("write image: %v", err)
	}
	desc, err := remote.Head(ref)
	if err != nil {
		t.Fatalf("head image: %v", err)
	}
	return ref, ref.Context().Digest(desc.Digest.String())
}

func referrerLayerDigest(t *testing.T, digestRef name.Digest, predicateType string) (manifestDigest, layerDigest string) {
	t.Helper()
	index, err := ociremote.Referrers(digestRef, "")
	if err != nil {
		t.Fatalf("list referrers: %v", err)
	}
	for _, m := range index.Manifests {
		if m.Annotations[ociremote.BundlePredicateType] != predicateType {
			continue
		}
		img, err := remote.Image(digestRef.Context().Digest(m.Digest.String()))
		if err != nil {
			t.Fatalf("fetch referrer %s: %v", m.Digest, err)
		}
		manifest, err := img.Manifest()
		if err != nil {
			t.Fatalf("referrer manifest %s: %v", m.Digest, err)
		}
		if len(manifest.Layers) != 1 {
			t.Fatalf("referrer %s has %d layers", m.Digest, len(manifest.Layers))
		}
		return m.Digest.String(), manifest.Layers[0].Digest.String()
	}
	t.Fatalf("no referrer with predicate %s (manifests: %+v)", predicateType, index.Manifests)
	return "", ""
}

func roundTripFailingDigest(digest string) http.RoundTripper {
	body := []byte(`{"errors":[{"code":"UNKNOWN","message":"transient registry failure"}]}`)
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if requestHasDigest(req, digest) {
			return &http.Response{
				StatusCode:    http.StatusInternalServerError,
				Status:        "500 Internal Server Error",
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{"Content-Type": []string{"application/json"}},
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		}
		return http.DefaultTransport.RoundTrip(req)
	})
}

func requestHasDigest(req *http.Request, digest string) bool {
	escaped := strings.ReplaceAll(digest, ":", "%3A")
	escapedLower := strings.ReplaceAll(digest, ":", "%3a")
	for _, candidate := range []string{req.URL.Path, req.URL.RawPath, req.URL.RequestURI(), req.URL.EscapedPath()} {
		if strings.Contains(candidate, digest) || strings.Contains(candidate, escaped) || strings.Contains(candidate, escapedLower) {
			return true
		}
	}
	return false
}

func TestGetBundles_BundleBlobFetchError(t *testing.T) {
	ref, digestRef := newReferrerTestRegistry(t)

	layer := static.NewLayer([]byte("not-a-sigstore-bundle"), types.MediaType("application/vnd.example.sbom+json"))
	err := ociremote.WriteReferrer(digestRef, "application/vnd.example.sbom+json", []v1.Layer{layer}, map[string]string{
		"org.opencontainers.image.title": "sbom",
	})
	assert.NoError(t, err)

	err = ociremote.WriteAttestationNewBundleFormat(digestRef, testAttestation, "https://slsa.dev/provenance/v1")
	assert.NoError(t, err)

	const failedPredicate = "https://example.com/sbom/v1"
	badBundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","unfetched":true}`)
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, badBundle, failedPredicate)
	assert.NoError(t, err)

	manifestDigest, layerDigest := referrerLayerDigest(t, digestRef, failedPredicate)
	opts := []ociremote.Option{
		ociremote.WithRemoteOptions(remote.WithTransport(roundTripFailingDigest(layerDigest))),
	}

	var bundles []*sgbundle.Bundle
	var hash *v1.Hash
	stderr := ui.RunWithTestCtx(func(ctx context.Context, _ ui.WriteFunc) {
		bundles, hash, err = GetBundles(ctx, ref, opts)
	})

	assert.Error(t, err)
	var noMatch *ErrNoMatchingAttestations
	assert.NotErrorAs(t, err, &noMatch)
	var terr *transport.Error
	assert.ErrorAs(t, err, &terr)
	if terr != nil {
		assert.Equal(t, http.StatusInternalServerError, terr.StatusCode)
	}
	assert.ErrorContains(t, err, manifestDigest)
	assert.Contains(t, stderr, manifestDigest)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)

	expected := sgbundle.Bundle{}
	assert.NoError(t, expected.UnmarshalJSON(testAttestation))
	if len(bundles) == 1 && !proto.Equal(bundles[0].Bundle, &expected) {
		t.Errorf("got %v, want %v", bundles[0].Bundle, &expected)
	}
}

func TestGetBundles_NonBundleFetchErrorIgnored(t *testing.T) {
	ref, digestRef := newReferrerTestRegistry(t)

	layer := static.NewLayer([]byte("not-a-sigstore-bundle"), types.MediaType("application/vnd.example.sbom+json"))
	err := ociremote.WriteReferrer(digestRef, "application/vnd.example.sbom+json", []v1.Layer{layer}, nil)
	assert.NoError(t, err)
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, testAttestation, "https://slsa.dev/provenance/v1")
	assert.NoError(t, err)

	index, err := ociremote.Referrers(digestRef, "")
	assert.NoError(t, err)
	var nonBundle string
	bundlesFound := 0
	for _, m := range index.Manifests {
		if m.Annotations[sigstoreBundleContentAnnotation] != "" ||
			m.Annotations[ociremote.BundlePredicateType] != "" ||
			strings.HasPrefix(m.ArtifactType, sigstoreBundleMediaTypePrefix) {
			bundlesFound++
			continue
		}
		nonBundle = m.Digest.String()
	}
	assert.Equal(t, 1, bundlesFound)
	assert.NotEmpty(t, nonBundle)

	opts := []ociremote.Option{
		ociremote.WithRemoteOptions(remote.WithTransport(roundTripFailingDigest(nonBundle))),
	}
	bundles, hash, err := GetBundles(context.Background(), ref, opts)
	assert.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.NotNil(t, hash)
}

func TestGetBundles_OnlyBundleFetchError(t *testing.T) {
	ref, digestRef := newReferrerTestRegistry(t)

	const failedPredicate = "https://slsa.dev/provenance/v1"
	badBundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","unfetched":true}`)
	err := ociremote.WriteAttestationNewBundleFormat(digestRef, badBundle, failedPredicate)
	assert.NoError(t, err)

	manifestDigest, layerDigest := referrerLayerDigest(t, digestRef, failedPredicate)
	opts := []ociremote.Option{
		ociremote.WithRemoteOptions(remote.WithTransport(roundTripFailingDigest(layerDigest))),
	}
	bundles, hash, err := GetBundles(context.Background(), ref, opts)
	assert.Error(t, err)
	var noMatch *ErrNoMatchingAttestations
	assert.NotErrorAs(t, err, &noMatch)
	assert.ErrorContains(t, err, manifestDigest)
	assert.Empty(t, bundles)
	assert.Nil(t, hash)
}

// TODO: This test is getting long and maybe should be refactored into a
// table-based test to exercise more permutations.
func TestVerifyImageAttestationsSigstoreBundle(t *testing.T) {
	r := registry.New(registry.WithReferrersSupport(true))
	s := httptest.NewServer(r)
	defer s.Close()

	u, err := url.Parse(s.URL)
	assert.NoError(t, err)

	ref, err := name.ParseReference(fmt.Sprintf("%s/repo:tag", u.Host))
	assert.NoError(t, err)

	ref2, err := name.ParseReference(fmt.Sprintf("%s/repo:tag2", u.Host))
	assert.NoError(t, err)

	// Parse test root
	trustedRoot, err := root.NewTrustedRootFromJSON(testTrustedRootPGI)
	assert.NoError(t, err)

	// Test data uses empty image
	assert.NoError(t, remote.Write(ref, empty.Image))

	// Also write a second image to test that we only verify the correct image
	randomImage, err := random.Image(10, 10)
	assert.NoError(t, err)
	assert.NoError(t, remote.Write(ref2, randomImage))

	// Attempt to verify non-existent attestation
	atts, bundleVerified, err := VerifyImageAttestations(context.Background(), ref, &CheckOpts{
		TrustedMaterial: trustedRoot,
		Identities: []Identity{
			{
				IssuerRegExp:  ".*",
				SubjectRegExp: ".*",
			},
		},
	})
	var errNoMatchingAttestations *ErrNoMatchingAttestations
	assert.ErrorAs(t, err, &errNoMatchingAttestations)
	assert.False(t, bundleVerified)
	assert.Len(t, atts, 0)

	// Get digest from tag
	desc, err := remote.Head(ref)
	assert.NoError(t, err)
	digestRef := ref.Context().Digest(desc.Digest.String())

	// Write valid test attestation
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, testAttestation, "https://cosign.sigstore.dev/attestation/v1")
	assert.NoError(t, err)

	// Verify the attestation
	atts, bundleVerified, err = VerifyImageAttestations(context.Background(), ref, &CheckOpts{
		TrustedMaterial: trustedRoot,
		Identities: []Identity{
			{
				IssuerRegExp:  ".*",
				SubjectRegExp: ".*",
			},
		},
	})
	assert.NoError(t, err)
	assert.True(t, bundleVerified)
	assert.Len(t, atts, 1)

	// Wrong identity should not verify
	atts, bundleVerified, err = VerifyImageAttestations(context.Background(), ref, &CheckOpts{
		TrustedMaterial: trustedRoot,
		Identities: []Identity{
			{
				IssuerRegExp:  ".*",
				SubjectRegExp: "wrong",
			},
		},
	})
	assert.ErrorAs(t, err, &errNoMatchingAttestations)
	assert.False(t, bundleVerified)
	assert.Len(t, atts, 0)

	// Add same attestation to different image with different digest to test that we only verify the correct image
	// Get digest from tag
	desc, err = remote.Head(ref2)
	assert.NoError(t, err)
	digestRef = ref2.Context().Digest(desc.Digest.String())

	// Write valid test attestation
	err = ociremote.WriteAttestationNewBundleFormat(digestRef, testAttestation, "https://cosign.sigstore.dev/attestation/v1")
	assert.NoError(t, err)

	// Verify the attestation
	atts, bundleVerified, err = VerifyImageAttestations(context.Background(), ref2, &CheckOpts{
		TrustedMaterial: trustedRoot,
		Identities: []Identity{
			{
				IssuerRegExp:  ".*",
				SubjectRegExp: ".*",
			},
		},
	})
	assert.Error(t, err)
	assert.ErrorAs(t, err, &errNoMatchingAttestations)
	// TODO: This error message comes from sigstore-go. We may want to update the upstream with a sentinel error type.
	assert.ErrorContains(t, err, "provided artifact digest does not match any digest in statement")
	assert.False(t, bundleVerified)
	assert.Len(t, atts, 0)
}
