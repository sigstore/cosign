// Copyright 2021 The Sigstore Authors.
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
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	ggcrlayout "github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/nozzle/throttler"
	"github.com/sigstore/cosign/v4/internal/pkg/cosign"
	"github.com/sigstore/cosign/v4/internal/ui"
	"github.com/sigstore/cosign/v4/pkg/oci"
	ociremote "github.com/sigstore/cosign/v4/pkg/oci/remote"
	"github.com/sigstore/cosign/v4/pkg/oci/static"
	"github.com/sigstore/cosign/v4/pkg/types"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/rekor/pkg/generated/client"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"
)

// Identity specifies an issuer/subject to verify a signature against.
// Both IssuerRegExp/SubjectRegExp support regexp while Issuer/Subject are for
// strict matching.
type Identity struct {
	Issuer        string
	Subject       string
	IssuerRegExp  string
	SubjectRegExp string
}

// CheckOpts are the options for checking signatures.
type CheckOpts struct {
	// RegistryClientOpts are the options for interacting with the container registry.
	RegistryClientOpts []ociremote.Option

	// Annotations optionally specifies image signature annotations to verify.
	Annotations map[string]any

	// ClaimVerifier, if provided, verifies claims present in the oci.Signature.
	ClaimVerifier func(sig oci.Signature, imageDigest v1.Hash, annotations map[string]any) error

	// TrustedMaterial contains trusted metadata for all Sigstore services.
	TrustedMaterial root.TrustedMaterial

	// RekorClient, if set, is used to make online tlog calls use to verify signatures and public keys.
	RekorClient *client.Rekor

	// SigVerifier is used to verify signatures.
	SigVerifier signature.Verifier
	// PKOpts are the options provided to `SigVerifier.PublicKey()`.
	PKOpts []signature.PublicKeyOption

	// CertGithubWorkflowTrigger is the GitHub Workflow Trigger name expected for a certificate to be valid. The empty string means any certificate can be valid.
	CertGithubWorkflowTrigger string
	// CertGithubWorkflowSha is the GitHub Workflow SHA expected for a certificate to be valid. The empty string means any certificate can be valid.
	CertGithubWorkflowSha string
	// CertGithubWorkflowName is the GitHub Workflow Name expected for a certificate to be valid. The empty string means any certificate can be valid.
	CertGithubWorkflowName string
	// CertGithubWorkflowRepository is the GitHub Workflow Repository  expected for a certificate to be valid. The empty string means any certificate can be valid.
	CertGithubWorkflowRepository string
	// CertGithubWorkflowRef is the GitHub Workflow Ref expected for a certificate to be valid. The empty string means any certificate can be valid.
	CertGithubWorkflowRef string

	// IgnoreSCT requires that a certificate contain an embedded SCT during verification. An SCT is proof of inclusion in a
	// certificate transparency log.
	IgnoreSCT bool
	// Detached SCT. Optional, as the SCT is usually embedded in the certificate.
	SCT []byte

	// SignatureRef is the reference to the signature file. PayloadRef should always be specified as well (though it’s possible for a _some_ signatures to be verified without it, with a warning).
	SignatureRef string
	// PayloadRef is a reference to the payload file. Applicable only if SignatureRef is set.
	PayloadRef string

	// Identities is an array of Identity (Subject, Issuer) matchers that have
	// to be met for the signature to ve valid.
	Identities []Identity

	// Force offline verification of the signature
	Offline bool

	// Set of flags to verify an RFC3161 timestamp used for trusted timestamping
	// TSACertificate is the certificate used to sign the timestamp. Optional, if provided in the timestamp
	TSACertificate *x509.Certificate
	// TSARootCertificates are the set of roots to verify the TSA certificate
	TSARootCertificates []*x509.Certificate
	// TSAIntermediateCertificates are the set of intermediates for chain building
	TSAIntermediateCertificates []*x509.Certificate
	// UseSignedTimestamps enables timestamp verification using a TSA
	UseSignedTimestamps bool
	// TimestampThreshold is the minimum number of verified signed timestamps.
	// A value above 0 enables signed timestamp verification even if
	// UseSignedTimestamps is not set. If 0 and UseSignedTimestamps is set,
	// 1 signed timestamp is required.
	TimestampThreshold int

	// IgnoreTlog skip tlog verification
	IgnoreTlog bool
	// RekorThreshold is the minimum number of verified transparency log
	// entries required when IgnoreTlog is not set. Defaults to 1 if unset.
	RekorThreshold int

	// The amount of maximum workers for parallel executions.
	// Defaults to 10.
	MaxWorkers int

	// Should the experimental OCI 1.1 behaviour be enabled or not.
	// Defaults to false.
	ExperimentalOCI11 bool
	// AllowCertificateChain permits bundles with version >= v0.3 to contain
	// X.509 certificate chains in the verification material.
	AllowCertificateChain bool
}

// BundleOptions returns sigstore-go bundle options based on CheckOpts.
func (co *CheckOpts) BundleOptions() []sgbundle.Option {
	var opts []sgbundle.Option
	if co.AllowCertificateChain {
		opts = append(opts, sgbundle.AllowCertificateChain())
	}
	return opts
}

type verifyTrustedMaterial struct {
	root.TrustedMaterial
	keyTrustedMaterial root.TrustedMaterial
}

func (v *verifyTrustedMaterial) PublicKeyVerifier(hint string) (root.TimeConstrainedVerifier, error) {
	if v.keyTrustedMaterial == nil {
		return nil, fmt.Errorf("no public key material available")
	}
	return v.keyTrustedMaterial.PublicKeyVerifier(hint)
}

func (co *CheckOpts) rekorThreshold() int {
	if co.RekorThreshold > 0 {
		return co.RekorThreshold
	}
	return 1
}

// useSignedTimestamps reports whether signed timestamps are verified, either
// because UseSignedTimestamps is set or a positive TimestampThreshold is set.
func (co *CheckOpts) useSignedTimestamps() bool {
	return co.UseSignedTimestamps || co.TimestampThreshold > 0
}

func (co *CheckOpts) timestampThreshold() int {
	if co.TimestampThreshold > 0 {
		return co.TimestampThreshold
	}
	return 1
}

// verificationOptions returns the verification options for verifying with sigstore-go.
func (co *CheckOpts) verificationOptions() (trustedMaterial root.TrustedMaterial, verifierOptions []verify.VerifierOption, policyOptions []verify.PolicyOption, err error) {
	if co.TrustedMaterial == nil && co.SigVerifier == nil {
		return nil, nil, nil, fmt.Errorf("a trusted root is required for identity-based verification")
	}

	policyOptions = make([]verify.PolicyOption, 0)

	if len(co.Identities) > 0 {
		var sanMatcher verify.SubjectAlternativeNameMatcher
		var issuerMatcher verify.IssuerMatcher
		if len(co.Identities) > 1 {
			return nil, nil, nil, fmt.Errorf("unsupported: multiple identities are not supported at this time")
		}
		sanMatcher, err = verify.NewSANMatcher(co.Identities[0].Subject, co.Identities[0].SubjectRegExp)
		if err != nil {
			return nil, nil, nil, err
		}

		issuerMatcher, err = verify.NewIssuerMatcher(co.Identities[0].Issuer, co.Identities[0].IssuerRegExp)
		if err != nil {
			return nil, nil, nil, err
		}

		extensions := certificate.Extensions{
			GithubWorkflowTrigger:    co.CertGithubWorkflowTrigger,
			GithubWorkflowSHA:        co.CertGithubWorkflowSha,
			GithubWorkflowName:       co.CertGithubWorkflowName,
			GithubWorkflowRepository: co.CertGithubWorkflowRepository,
			GithubWorkflowRef:        co.CertGithubWorkflowRef,
		}

		certificateIdentities, err := verify.NewCertificateIdentity(sanMatcher, issuerMatcher, extensions)
		if err != nil {
			return nil, nil, nil, err
		}
		policyOptions = []verify.PolicyOption{verify.WithCertificateIdentity(certificateIdentities)}
	}

	// Wrap TrustedMaterial
	vTrustedMaterial := &verifyTrustedMaterial{TrustedMaterial: co.TrustedMaterial}

	verifierOptions = make([]verify.VerifierOption, 0)

	if co.SigVerifier != nil {
		// We are verifying with a public key
		policyOptions = append(policyOptions, verify.WithKey())
		newExpiringKey := root.NewExpiringKey(co.SigVerifier, time.Time{}, time.Time{})
		vTrustedMaterial.keyTrustedMaterial = root.NewTrustedPublicKeyMaterial(func(_ string) (root.TimeConstrainedVerifier, error) {
			return newExpiringKey, nil
		})
	} else { //nolint:gocritic
		// We are verifying with a certificate
		if !co.IgnoreSCT {
			verifierOptions = append(verifierOptions, verify.WithSignedCertificateTimestamps(1))
		}
	}

	if !co.IgnoreTlog {
		verifierOptions = append(verifierOptions, verify.WithTransparencyLog(co.rekorThreshold()))
		// If you aren't using a signed timestamp, use the time from the transparency log
		// to verify Fulcio certificates, or require no timestamp to verify a key.
		// For Rekor v2, a signed timestamp must be provided.
		if !co.useSignedTimestamps() {
			if co.SigVerifier == nil {
				verifierOptions = append(verifierOptions, verify.WithIntegratedTimestamps(1))
			} else {
				verifierOptions = append(verifierOptions, verify.WithNoObserverTimestamps())
			}
		}
	}
	if co.useSignedTimestamps() {
		verifierOptions = append(verifierOptions, verify.WithSignedTimestamps(co.timestampThreshold()))
	}
	// A time verification policy must be provided. Without a signed timestamp or integrated timestamp,
	// verify a certificate with the current time, or require no timestamp to verify a key.
	if co.IgnoreTlog && !co.useSignedTimestamps() {
		if co.SigVerifier == nil {
			verifierOptions = append(verifierOptions, verify.WithCurrentTime())
		} else {
			verifierOptions = append(verifierOptions, verify.WithNoObserverTimestamps())
		}
	}

	return vTrustedMaterial, verifierOptions, policyOptions, nil
}

// CheckCertificatePolicy checks that the certificate subject and issuer match
// the expected values.
func CheckCertificatePolicy(cert *x509.Certificate, co *CheckOpts) error {
	ce := CertExtensions{Cert: cert}

	if err := validateCertExtensions(ce, co); err != nil {
		return err
	}
	oidcIssuer := ce.GetIssuer()
	sans := cryptoutils.GetSubjectAlternateNames(cert)
	// If there are identities given, go through them and if one of them
	// matches, call that good, otherwise, return an error.
	if len(co.Identities) > 0 {
		for _, identity := range co.Identities {
			issuerMatches := false
			switch {
			// Check the issuer first
			case identity.IssuerRegExp != "":
				if regex, err := regexp.Compile(identity.IssuerRegExp); err != nil {
					return fmt.Errorf("malformed issuer in identity: %s : %w", identity.IssuerRegExp, err)
				} else if regex.MatchString(oidcIssuer) {
					issuerMatches = true
				}
			case identity.Issuer != "":
				if identity.Issuer == oidcIssuer {
					issuerMatches = true
				}
			default:
				// No issuer constraint on this identity, so checks out
				issuerMatches = true
			}

			// Then the subject
			subjectMatches := false
			switch {
			case identity.SubjectRegExp != "":
				regex, err := regexp.Compile(identity.SubjectRegExp)
				if err != nil {
					return fmt.Errorf("malformed subject in identity: %s : %w", identity.SubjectRegExp, err)
				}
				if slices.ContainsFunc(sans, regex.MatchString) {
					subjectMatches = true
				}
			case identity.Subject != "":
				if slices.Contains(sans, identity.Subject) {
					subjectMatches = true
				}
			default:
				// No subject constraint on this identity, so checks out
				subjectMatches = true
			}
			if subjectMatches && issuerMatches {
				// If both issuer / subject match, return verified
				return nil
			}
		}
		return &VerificationFailure{
			fmt.Errorf("none of the expected identities matched what was in the certificate, got subjects [%s] with issuer %s", strings.Join(sans, ", "), oidcIssuer),
		}
	}
	return nil
}

func validateCertExtensions(ce CertExtensions, co *CheckOpts) error {
	if co.CertGithubWorkflowTrigger != "" {
		if ce.GetCertExtensionGithubWorkflowTrigger() != co.CertGithubWorkflowTrigger {
			return &VerificationFailure{
				fmt.Errorf("expected GitHub Workflow Trigger not found in certificate"),
			}
		}
	}

	if co.CertGithubWorkflowSha != "" {
		if ce.GetExtensionGithubWorkflowSha() != co.CertGithubWorkflowSha {
			return &VerificationFailure{
				fmt.Errorf("expected GitHub Workflow SHA not found in certificate"),
			}
		}
	}

	if co.CertGithubWorkflowName != "" {
		if ce.GetCertExtensionGithubWorkflowName() != co.CertGithubWorkflowName {
			return &VerificationFailure{
				fmt.Errorf("expected GitHub Workflow Name not found in certificate"),
			}
		}
	}

	if co.CertGithubWorkflowRepository != "" {
		if ce.GetCertExtensionGithubWorkflowRepository() != co.CertGithubWorkflowRepository {
			return &VerificationFailure{
				fmt.Errorf("expected GitHub Workflow Repository not found in certificate"),
			}
		}
	}

	if co.CertGithubWorkflowRef != "" {
		if ce.GetCertExtensionGithubWorkflowRef() != co.CertGithubWorkflowRef {
			return &VerificationFailure{
				fmt.Errorf("expected GitHub Workflow Ref not found in certificate"),
			}
		}
	}
	return nil
}

// VerifyImageAttestations does all the main cosign checks in a loop, returning the verified attestations.
// If there were no valid attestations, we return an error.
func VerifyImageAttestations(ctx context.Context, signedImgRef name.Reference, co *CheckOpts, nameOpts ...name.Option) (checkedAttestations []oci.Signature, bundleVerified bool, err error) {
	bundles, hash, err := GetBundles(ctx, signedImgRef, co.RegistryClientOpts, nameOpts...)
	if err != nil {
		return nil, false, err
	}
	return verifyImageAttestationsSigstoreBundles(ctx, bundles, hash, co)
}

// VerifyLocalImageAttestations verifies attestations from a saved, local image, without any network calls,
// returning the verified attestations.
// If there were no valid signatures, we return an error.
func VerifyLocalImageAttestations(ctx context.Context, path string, co *CheckOpts) (checkedAttestations []oci.Signature, bundleVerified bool, err error) {
	bundles, hash, err := GetLocalBundles(path, co.BundleOptions()...)
	if err != nil {
		return nil, false, err
	}

	return verifyImageAttestationsSigstoreBundles(ctx, bundles, hash, co)
}

// CheckExpiry confirms the time provided is within the valid period of the certificate and optionally
// all issuing CA certificates.
func CheckExpiry(cert *x509.Certificate, issuingChain []*x509.Certificate, it time.Time) error {
	ft := func(t time.Time) string {
		return t.Format(time.RFC3339)
	}
	if cert.NotAfter.Before(it) {
		return &VerificationFailure{
			fmt.Errorf("certificate expired before observed time: %s is before %s",
				ft(cert.NotAfter), ft(it)),
		}
	}
	if cert.NotBefore.After(it) {
		return &VerificationFailure{
			fmt.Errorf("certificate was issued after observed time: %s is after %s",
				ft(cert.NotBefore), ft(it)),
		}
	}
	for _, c := range issuingChain {
		if c.NotAfter.Before(it) {
			return &VerificationFailure{
				fmt.Errorf("issuing CA certificate expired before observed time: %s is before %s",
					ft(c.NotAfter), ft(it)),
			}
		}
		if c.NotBefore.After(it) {
			return &VerificationFailure{
				fmt.Errorf("issuing CA certificate was issued after observed time: %s is after %s",
					ft(c.NotBefore), ft(it)),
			}
		}
	}
	return nil
}

func TrustedCert(cert *x509.Certificate, roots *x509.CertPool, intermediates *x509.CertPool) ([][]*x509.Certificate, error) {
	chains, err := cert.Verify(x509.VerifyOptions{
		// THIS IS IMPORTANT: WE DO NOT CHECK TIMES HERE
		// THE CERTIFICATE IS TREATED AS TRUSTED FOREVER
		// WE CHECK THAT THE SIGNATURES WERE CREATED DURING THIS WINDOW
		CurrentTime:   cert.NotBefore,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageCodeSigning,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("cert verification failed: %w. Check your TUF root (see cosign initialize) or set a custom root with env var SIGSTORE_ROOT_FILE", err)
	}
	return chains, nil
}

func correctAnnotations(wanted, have map[string]any) bool {
	for k, v := range wanted {
		if have[k] != v {
			return false
		}
	}
	return true
}

// sigstoreBundleMediaTypePrefix matches every published Sigstore bundle media type.
const sigstoreBundleMediaTypePrefix = "application/vnd.dev.sigstore.bundle"

// sigstoreBundleContentAnnotation is set on bundle referrers written by cosign.
// Some registries copy this annotation into the referrers list even when they
// report the config media type instead of the manifest artifact type.
const sigstoreBundleContentAnnotation = "dev.sigstore.bundle.content"

// GetBundles returns the Sigstore bundles attached to signedImgRef as OCI referrers.
// Referrers that are not Sigstore bundles are ignored. A failure to fetch a bundle
// referrer, or a referrer that cannot be classified, is returned so callers can
// tell a registry failure from an image that has no attestations. Bundles that
// were fetched are returned with that error; the set is partial.
func GetBundles(ctx context.Context, signedImgRef name.Reference, registryClientOpts []ociremote.Option, nameOpts ...name.Option) ([]*sgbundle.Bundle, *v1.Hash, error) {
	// This is a carefully optimized sequence for fetching the signatures of the
	// entity that minimizes registry requests when supplied with a digest input
	digest, err := ociremote.ResolveDigest(signedImgRef, registryClientOpts...)
	if err != nil {
		if terr := (&transport.Error{}); errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound {
			return nil, nil, &ErrImageTagNotFound{
				fmt.Errorf("image tag not found: %w", err),
			}
		}
		return nil, nil, err
	}
	h, err := v1.NewHash(digest.Identifier())
	if err != nil {
		return nil, nil, err
	}

	index, err := ociremote.Referrers(digest, "", registryClientOpts...)
	if err != nil {
		return nil, nil, err
	}

	bundleRepo := digest.Repository
	if targetRepo := ociremote.TargetRepositoryFromOptions(registryClientOpts...); (targetRepo != name.Repository{}) {
		bundleRepo = targetRepo
	}

	var bundles = make([]*sgbundle.Bundle, 0, len(index.Manifests))
	fetchErrs := make([]error, 0, len(index.Manifests))
	for _, result := range index.Manifests {
		var st name.Reference
		if len(nameOpts) > 0 {
			st, err = name.ParseReference(fmt.Sprintf("%s@%s", bundleRepo, result.Digest.String()), nameOpts...)
			if err != nil {
				return nil, nil, err
			}
		} else {
			st = bundleRepo.Digest(result.Digest.String())
		}
		bundle, err := ociremote.Bundle(st, registryClientOpts...)
		if err != nil {
			// Non-Sigstore referrers are expected in the index and are skipped.
			// A bundle whose manifest or blob cannot be fetched must not be
			// dropped: that is indistinguishable from "no attestations".
			if shouldReportReferrerFetchError(&result, err) {
				ui.Warnf(ctx, "failed to fetch referrer %s: %v", result.Digest, err)
				fetchErrs = append(fetchErrs, fmt.Errorf("fetching referrer %s: %w", result.Digest, err))
			}
			continue
		}
		bundles = append(bundles, bundle)
	}

	if len(fetchErrs) > 0 {
		err := fmt.Errorf("failed to fetch bundle referrers: %w", errors.Join(fetchErrs...))
		if len(bundles) == 0 {
			return nil, nil, err
		}
		return bundles, &h, err
	}

	if len(bundles) == 0 {
		return nil, nil, &ErrNoMatchingAttestations{
			fmt.Errorf("no valid bundles exist in registry"),
		}
	}

	return bundles, &h, nil
}

// isSigstoreBundleReferrer reports whether the referrers-list descriptor is a
// Sigstore bundle. Registries differ on whether they populate artifactType from
// the manifest artifact type or from the config media type, so bundle
// annotations are checked as well.
func isSigstoreBundleReferrer(desc *v1.Descriptor) bool {
	return strings.HasPrefix(desc.ArtifactType, sigstoreBundleMediaTypePrefix) ||
		desc.Annotations[sigstoreBundleContentAnnotation] != "" ||
		desc.Annotations[ociremote.BundlePredicateType] != ""
}

// isKnownNonBundleReferrer reports whether the descriptor is explicitly some
// other artifact. An empty artifact type is not enough to decide.
func isKnownNonBundleReferrer(desc *v1.Descriptor) bool {
	return desc.ArtifactType != "" && !isSigstoreBundleReferrer(desc)
}

// isReferrerFetchError reports whether err means the referrer manifest or blob
// was not retrieved. Parse failures for a payload that was fetched are not
// fetch errors; non-Sigstore referrers fail that way and stay skipped.
func isReferrerFetchError(err error) bool {
	var terr *transport.Error
	if errors.As(err, &terr) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// shouldReportReferrerFetchError reports whether a referrer error has to be
// returned. Known non-Sigstore referrers are ignored. Bundle referrers and
// referrers that could not be classified are reported when the failure is a
// fetch, so a registry error is not turned into an empty attestation set.
func shouldReportReferrerFetchError(desc *v1.Descriptor, err error) bool {
	if isKnownNonBundleReferrer(desc) {
		return false
	}
	return isReferrerFetchError(err)
}

// bundleDescriptor holds the digest and path to a bundle blob in a local OCI layout
type bundleDescriptor struct {
	digest   v1.Hash
	blobPath string
}

// HasLocalBundles checks if a local OCI layout has v3 sigstore bundles.
// V3 bundles are stored as separate images with layers having
// media type "application/vnd.dev.sigstore.bundle".
func HasLocalBundles(path string) (bool, error) {
	return hasLocalSigstoreBundles(path)
}

// HasLocalAttestationBundles checks if a local OCI layout has v3 sigstore bundles for attestations.
func HasLocalAttestationBundles(path string) (bool, error) {
	descriptors, _, err := getLocalAttestationBundleDescriptors(path)
	if err != nil {
		return false, err
	}
	return len(descriptors) > 0, nil
}

// GetLocalBundles retrieves v3 sigstore bundles from a local OCI layout.
// Returns bundles, target image hash, and error. Invalid bundles are logged and skipped.
func GetLocalBundles(path string, bundleOpts ...sgbundle.Option) ([]*sgbundle.Bundle, *v1.Hash, error) {
	descriptors, hash, err := getLocalBundleDescriptors(path)
	if err != nil {
		return nil, nil, err
	}

	if hash != nil && len(descriptors) > 0 {
		targetBlobPath := filepath.Clean(filepath.Join(path, "blobs", hash.Algorithm, hash.Hex))
		targetBytes, err := os.ReadFile(targetBlobPath)
		if err != nil {
			return nil, nil, fmt.Errorf("reading target manifest blob %s: %w", hash.Hex, err)
		}
		actualTargetHash, _, err := v1.SHA256(bytes.NewReader(targetBytes))
		if err != nil {
			return nil, nil, fmt.Errorf("hashing target manifest blob %s: %w", hash.Hex, err)
		}
		if actualTargetHash != *hash {
			return nil, nil, fmt.Errorf("target manifest digest mismatch: index.json declares %s, but blob hashes to %s", *hash, actualTargetHash)
		}
	}

	bundles := make([]*sgbundle.Bundle, 0, len(descriptors))
	for _, descriptor := range descriptors {
		bundleBytes, err := os.ReadFile(filepath.Join(path, descriptor.blobPath))
		if err != nil {
			ui.Warnf(context.Background(), "Failed to read bundle blob %s: %v", descriptor.digest.Hex, err)
			continue
		}

		actualBundleHash, _, err := v1.SHA256(bytes.NewReader(bundleBytes))
		if err != nil || actualBundleHash != descriptor.digest {
			ui.Warnf(context.Background(), "Bundle blob %s digest mismatch: got %s", descriptor.digest.Hex, actualBundleHash.Hex)
			continue
		}

		pb := &protobundle.Bundle{}
		if err := protojson.Unmarshal(bundleBytes, pb); err != nil {
			ui.Warnf(context.Background(), "Failed to unmarshal bundle %s: %v", descriptor.digest.Hex, err)
			continue
		}
		bundle, err := sgbundle.NewBundle(pb, bundleOpts...)
		if err != nil {
			ui.Warnf(context.Background(), "Failed to create bundle %s: %v", descriptor.digest.Hex, err)
			continue
		}

		if !bundle.MinVersion("v0.3") {
			ui.Warnf(context.Background(), "Bundle %s version too old (requires v0.3+)", descriptor.digest.Hex)
			continue
		}

		bundles = append(bundles, bundle)
	}

	if len(bundles) == 0 {
		return nil, nil, &ErrNoMatchingAttestations{
			fmt.Errorf("no valid bundles found in local layout"),
		}
	}

	return bundles, hash, nil
}

func hasLocalSigstoreBundles(path string) (bool, error) {
	descriptors, _, err := getLocalBundleDescriptors(path)
	if err != nil {
		return false, err
	}
	return len(descriptors) > 0, nil
}

func getLocalAttestationBundleDescriptors(path string) ([]bundleDescriptor, *v1.Hash, error) {
	return getLocalBundleDescriptorsWithFilter(path, true)
}

func getLocalBundleDescriptors(path string) ([]bundleDescriptor, *v1.Hash, error) {
	return getLocalBundleDescriptorsWithFilter(path, false)
}

func getLocalBundleDescriptorsWithFilter(path string, isAttestation bool) ([]bundleDescriptor, *v1.Hash, error) {
	p, err := ggcrlayout.FromPath(path)
	if err != nil {
		return nil, nil, fmt.Errorf("loading OCI layout from %s: %w", path, err)
	}

	ii, err := p.ImageIndex()
	if err != nil {
		return nil, nil, fmt.Errorf("getting image index: %w", err)
	}

	manifest, err := ii.IndexManifest()
	if err != nil {
		return nil, nil, fmt.Errorf("getting index manifest: %w", err)
	}

	// Find the target image digest from the index manifest
	var targetDigest v1.Hash
	for _, m := range manifest.Manifests {
		if val, ok := m.Annotations["kind"]; ok && (val == "dev.cosignproject.cosign/image" || val == "dev.cosignproject.cosign/imageIndex") {
			targetDigest = m.Digest
			break
		}
	}
	if targetDigest.String() == "" {
		return nil, nil, nil
	}

	// Scan blobs/sha256 directory for referrer manifests
	blobsDir := filepath.Join(path, "blobs", "sha256")
	entries, err := os.ReadDir(blobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("reading blobs directory: %w", err)
	}

	var descriptors []bundleDescriptor
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		blobPath := filepath.Join(blobsDir, entry.Name())
		data, err := os.ReadFile(blobPath)
		if err != nil {
			continue
		}

		// Try to parse as manifest (skip blobs that aren't manifests)
		blobManifest, err := v1.ParseManifest(bytes.NewReader(data))
		if err != nil {
			continue
		}

		// Check if this is a referrer manifest pointing to our target
		if blobManifest.Subject != nil && blobManifest.Subject.Digest == targetDigest {
			if isAttestation && blobManifest.Annotations != nil && blobManifest.Annotations[ociremote.BundlePredicateType] == types.CosignSignPredicateType {
				continue
			}
			// Collect bundle layer descriptors from this referrer manifest
			for _, layer := range blobManifest.Layers {
				if strings.HasPrefix(string(layer.MediaType), "application/vnd.dev.sigstore.bundle") {
					// layer.Digest.Hex is validated by go-containerregistry to be a valid hex hash,
					// but use filepath.Clean for defense-in-depth against path traversal
					descriptors = append(descriptors, bundleDescriptor{
						digest:   layer.Digest,
						blobPath: filepath.Clean(filepath.Join("blobs", "sha256", layer.Digest.Hex)),
					})
				}
			}
		}
	}

	return descriptors, &targetDigest, nil
}

// verifyImageAttestationsSigstoreBundles verifies attestations from attached sigstore bundles
func verifyImageAttestationsSigstoreBundles(ctx context.Context, bundles []*sgbundle.Bundle, hash *v1.Hash, co *CheckOpts) (checkedAttestations []oci.Signature, atLeastOneBundleVerified bool, err error) {
	// Enforce this up front.
	if co.SigVerifier == nil && co.TrustedMaterial == nil {
		return nil, false, errors.New("one of verifier or trusted root is required")
	}

	digestBytes, err := hex.DecodeString(hash.Hex)
	if err != nil {
		return nil, false, err
	}

	artifactPolicyOption := verify.WithArtifactDigest(hash.Algorithm, digestBytes)

	attestations := make([]oci.Signature, len(bundles))
	bundlesVerified := make([]bool, len(bundles))

	workers := co.MaxWorkers
	if co.MaxWorkers == 0 {
		workers = cosign.DefaultMaxWorkers
	}
	t := throttler.New(workers, len(bundles))
	for i, bundle := range bundles {
		go func(bundle *sgbundle.Bundle, index int) {
			var att oci.Signature
			if err := func(bundle *sgbundle.Bundle) error {
				_, err := VerifyNewBundle(ctx, co, artifactPolicyOption, bundle)
				if err != nil {
					return err
				}
				dsse, ok := bundle.Content.(*protobundle.Bundle_DsseEnvelope)
				if !ok {
					return fmt.Errorf("bundle does not contain a DSSE envelope")
				}
				payload, err := json.Marshal(dsse.DsseEnvelope)
				if err != nil {
					return fmt.Errorf("marshaling DSSE envelope: %w", err)
				}

				// We will return a slice of `[]oci.Signature` from this function for compatibility
				// with the rest of the codebase. To do that, we wrap the verification output in a
				// `oci.Signature` using static.NewAttestation(). This type may contain additional
				// data such as the certificate chain, and rekor/tsa data, but for now we only use
				// the payload (DSSE). TODO: Add additional data to returned `oci.Signature`. This
				// can be done by passing a list of static.Option to NewAttestation (e.g. static.WithCertChain()).
				// Depends on https://github.com/sigstore/sigstore-go/issues/328
				att, err = static.NewAttestation(payload)
				if err != nil {
					return err
				}
				if co.ClaimVerifier != nil {
					if err := co.ClaimVerifier(att, *hash, co.Annotations); err != nil {
						return err
					}
				}
				bundlesVerified[index] = true

				return err
			}(bundle); err != nil {
				t.Done(err)
				return
			}

			attestations[index] = att
			t.Done(nil)
		}(bundle, i)

		// wait till workers are available
		t.Throttle()
	}

	for _, a := range attestations {
		if a != nil {
			checkedAttestations = append(checkedAttestations, a)
		}
	}

	for _, verified := range bundlesVerified {
		atLeastOneBundleVerified = atLeastOneBundleVerified || verified
	}

	if len(checkedAttestations) == 0 {
		return nil, false, &ErrNoMatchingAttestations{
			fmt.Errorf("no matching attestations: %w", errors.Join(t.Errs()...)),
		}
	}

	return checkedAttestations, atLeastOneBundleVerified, nil
}
