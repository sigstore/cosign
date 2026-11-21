// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package verify

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/sigstore/cosign/v4/internal/ui"
	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/pivkey"
	"github.com/sigstore/cosign/v4/pkg/cosign/pkcs11key"
	"github.com/sigstore/cosign/v4/pkg/oci"
	csignature "github.com/sigstore/cosign/v4/pkg/signature"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/payload"
)

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

// WarnExperimentalPQCOnly emits a warning banner when --experimental-pqc-only is enabled.
func WarnExperimentalPQCOnly(ctx context.Context) {
	ui.Warnf(ctx, "EXPERIMENTAL: --experimental-pqc-only is enabled. Only Sigstore v2 post-quantum (ML-DSA) bundles will be accepted. This feature is experimental and subject to breaking changes.")
}

// ValidatePQCOnlyFlags rejects CLI verification flags that are incompatible with --experimental-pqc-only.
// ignoreTlog is true when --rekor-threshold=0, and signedTimestamps is true when
// --timestamp-threshold is set to a positive value.
func ValidatePQCOnlyFlags(ignoreTlog, sk, signedTimestamps bool) error {
	if ignoreTlog {
		return errors.New("--rekor-threshold=0 cannot be used with --experimental-pqc-only")
	}
	if sk {
		return errors.New("--sk cannot be used with --experimental-pqc-only")
	}
	if signedTimestamps {
		return errors.New("--timestamp-threshold cannot be used with --experimental-pqc-only")
	}
	return nil
}

// ValidatePQCOnlyVerifier rejects non-ML-DSA-44 public keys when --experimental-pqc-only is enabled.
func ValidatePQCOnlyVerifier(sv signature.Verifier) error {
	if isNilInterface(sv) {
		return nil
	}
	pub, err := sv.PublicKey()
	if err != nil {
		return fmt.Errorf("getting public key from verifier: %w", err)
	}
	mldsaPub, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("--experimental-pqc-only requires an ML-DSA-44 public key, got %T", pub)
	}
	params, err := cryptoutils.ValidateMLDSAPublicKey(mldsaPub)
	if err != nil {
		return fmt.Errorf("--experimental-pqc-only requires a valid ML-DSA-44 public key: %w", err)
	}
	if params != mldsa.MLDSA44() {
		return fmt.Errorf("--experimental-pqc-only only supports ML-DSA-44 public keys (got %s): %w", params, cosign.ErrUnsupportedMLDSAParameters)
	}
	return nil
}

// LoadVerifierFromKey returns a signature.Verifier from the provided key flags to use for verifying an artifact.
// In the case of certain types of keys, it returns a close function that must be called by the calling method.
func LoadVerifierFromKey(ctx context.Context, keyRef, slot string, sk bool) (signature.Verifier, func(), error) {
	var sigVerifier signature.Verifier
	var err error
	switch {
	case keyRef != "":
		sigVerifier, err = csignature.PublicKeyFromKeyRef(ctx, keyRef)
		if err != nil {
			return nil, nil, fmt.Errorf("loading public key: %w", err)
		}
		pkcs11Key, ok := sigVerifier.(*pkcs11key.Key)
		closeSV := func() {}
		if ok {
			closeSV = pkcs11Key.Close
		}
		return sigVerifier, closeSV, nil
	case sk:
		sk, err := pivkey.GetKeyWithSlot(slot)
		if err != nil {
			return nil, nil, fmt.Errorf("opening piv token: %w", err)
		}
		sigVerifier, err = sk.Verifier()
		if err != nil {
			sk.Close()
			return nil, nil, fmt.Errorf("initializing piv token verifier: %w", err)
		}
		return sigVerifier, sk.Close, nil
	}
	return nil, func() {}, nil
}

// SetTrustedMaterial sets TrustedMaterial and PQCTrustedMaterial on CheckOpts, either from the provided trusted
// root path or from TUF. A trusted root file is used for both v1 and v2 bundles. From TUF, TrustedMaterial is
// loaded from the classical repository and PQCTrustedMaterial from the PQC repository, for each repository that
// is configured. If no PQC repository is configured, v2 bundles fail verification.
func SetTrustedMaterial(trustedRootPath string, verifyOnlyWithKey bool, co *cosign.CheckOpts) error {
	var err error
	if trustedRootPath != "" {
		co.TrustedMaterial, err = root.NewTrustedRootFromPath(trustedRootPath)
		if err != nil {
			return fmt.Errorf("loading trusted root: %w", err)
		}
		co.PQCTrustedMaterial = co.TrustedMaterial
		return nil
	}
	if verifyOnlyWithKey {
		return nil
	}
	hasClassical, err := cosign.HasTUFRepo(cosign.ClassicalTUFRepo)
	if err != nil {
		return fmt.Errorf("getting trusted root from TUF for bundle verification: %w", err)
	}
	hasPQC, err := cosign.HasPQCRepo()
	if err != nil {
		return fmt.Errorf("getting PQC trusted root from TUF for bundle verification: %w", err)
	}
	if hasClassical || !hasPQC {
		co.TrustedMaterial, err = cosign.TrustedRoot()
		if err != nil {
			return fmt.Errorf("getting trusted root from TUF for bundle verification: %w", err)
		}
	}
	if !hasPQC {
		co.PQCTrustedMaterialErr = fmt.Errorf("PQC %w (run `cosign initialize`)", cosign.ErrTUFRepoNotConfigured)
		return nil
	}
	return setPQCTrustedMaterial(co, cosign.PQCTrustedRoot)
}

// setPQCTrustedMaterial loads the PQC trusted root. If it cannot be loaded but
// a classical trusted root is available, the error is recorded so that only v2
// bundles fail verification and classical v1 bundles can still be verified.
func setPQCTrustedMaterial(co *cosign.CheckOpts, load func() (root.TrustedMaterial, error)) error {
	tm, err := load()
	if err == nil {
		co.PQCTrustedMaterial = tm
		return nil
	}
	err = fmt.Errorf("getting PQC trusted root from TUF for bundle verification: %w", err)
	if co.TrustedMaterial == nil {
		return err
	}
	co.PQCTrustedMaterialErr = err
	return nil
}

// PrintVerificationHeader prints boilerplate information after successful verification.
func PrintVerificationHeader(ctx context.Context, imgRef string, co *cosign.CheckOpts, bundleVerified, fulcioVerified bool) {
	ui.Infof(ctx, "\nVerification for %s --", imgRef)
	ui.Infof(ctx, "The following checks were performed on each of these signatures:")
	if co.ClaimVerifier != nil {
		if co.Annotations != nil {
			ui.Infof(ctx, "  - The specified annotations were verified.")
		}
		ui.Infof(ctx, "  - The cosign claims were validated")
	}
	if bundleVerified {
		ui.Infof(ctx, "  - Existence of the claims in the transparency log was verified offline")
	} else if co.RekorClient != nil {
		ui.Infof(ctx, "  - The claims were present in the transparency log")
		ui.Infof(ctx, "  - The signatures were integrated into the transparency log when the certificate was valid")
	}
	if co.SigVerifier != nil {
		ui.Infof(ctx, "  - The signatures were verified against the specified public key")
	}
	if fulcioVerified {
		if co.PQCOnly {
			ui.Infof(ctx, "  - The signing identity was verified against the transparency log")
		} else {
			ui.Infof(ctx, "  - The code-signing certificate or signing identity was verified using trusted root material")
		}
	}
}

// PrintVerification logs details about the verification to stdout.
func PrintVerification(ctx context.Context, verified []oci.Signature, output string) {
	switch output {
	case "text":
		for _, sig := range verified {
			if cert, err := sig.Cert(); err == nil && cert != nil {
				ce := cosign.CertExtensions{Cert: cert}
				sub := ""
				if sans := cryptoutils.GetSubjectAlternateNames(cert); len(sans) > 0 {
					sub = sans[0]
				}
				ui.Infof(ctx, "Certificate subject: %s", sub)
				if issuerURL := ce.GetIssuer(); issuerURL != "" {
					ui.Infof(ctx, "Certificate issuer URL: %s", issuerURL)
				}

				if githubWorkflowTrigger := ce.GetCertExtensionGithubWorkflowTrigger(); githubWorkflowTrigger != "" {
					ui.Infof(ctx, "GitHub Workflow Trigger: %s", githubWorkflowTrigger)
				}

				if githubWorkflowSha := ce.GetExtensionGithubWorkflowSha(); githubWorkflowSha != "" {
					ui.Infof(ctx, "GitHub Workflow SHA: %s", githubWorkflowSha)
				}
				if githubWorkflowName := ce.GetCertExtensionGithubWorkflowName(); githubWorkflowName != "" {
					ui.Infof(ctx, "GitHub Workflow Name: %s", githubWorkflowName)
				}

				if githubWorkflowRepository := ce.GetCertExtensionGithubWorkflowRepository(); githubWorkflowRepository != "" {
					ui.Infof(ctx, "GitHub Workflow Repository: %s", githubWorkflowRepository)
				}

				if githubWorkflowRef := ce.GetCertExtensionGithubWorkflowRef(); githubWorkflowRef != "" {
					ui.Infof(ctx, "GitHub Workflow Ref: %s", githubWorkflowRef)
				}
			}

			p, err := sig.Payload()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error fetching payload: %v", err)
				return
			}
			fmt.Println(string(p))
		}

	default:
		var outputKeys []payload.SimpleContainerImage
		for _, sig := range verified {
			p, err := sig.Payload()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error fetching payload: %v", err)
				return
			}

			ss := payload.SimpleContainerImage{}
			if err := json.Unmarshal(p, &ss); err != nil {
				fmt.Println("error decoding the payload:", err.Error())
				return
			}

			if cert, err := sig.Cert(); err == nil && cert != nil {
				ce := cosign.CertExtensions{Cert: cert}
				if ss.Optional == nil {
					ss.Optional = make(map[string]any)
				}
				sub := ""
				if sans := cryptoutils.GetSubjectAlternateNames(cert); len(sans) > 0 {
					sub = sans[0]
				}
				ss.Optional["Subject"] = sub
				if issuerURL := ce.GetIssuer(); issuerURL != "" {
					ss.Optional["Issuer"] = issuerURL
					ss.Optional[cosign.CertExtensionOIDCIssuer] = issuerURL
				}
				if githubWorkflowTrigger := ce.GetCertExtensionGithubWorkflowTrigger(); githubWorkflowTrigger != "" {
					ss.Optional[cosign.CertExtensionMap[cosign.CertExtensionGithubWorkflowTrigger]] = githubWorkflowTrigger
					ss.Optional[cosign.CertExtensionGithubWorkflowTrigger] = githubWorkflowTrigger
				}

				if githubWorkflowSha := ce.GetExtensionGithubWorkflowSha(); githubWorkflowSha != "" {
					ss.Optional[cosign.CertExtensionMap[cosign.CertExtensionGithubWorkflowSha]] = githubWorkflowSha
					ss.Optional[cosign.CertExtensionGithubWorkflowSha] = githubWorkflowSha
				}
				if githubWorkflowName := ce.GetCertExtensionGithubWorkflowName(); githubWorkflowName != "" {
					ss.Optional[cosign.CertExtensionMap[cosign.CertExtensionGithubWorkflowName]] = githubWorkflowName
					ss.Optional[cosign.CertExtensionGithubWorkflowName] = githubWorkflowName
				}

				if githubWorkflowRepository := ce.GetCertExtensionGithubWorkflowRepository(); githubWorkflowRepository != "" {
					ss.Optional[cosign.CertExtensionMap[cosign.CertExtensionGithubWorkflowRepository]] = githubWorkflowRepository
					ss.Optional[cosign.CertExtensionGithubWorkflowRepository] = githubWorkflowRepository
				}

				if githubWorkflowRef := ce.GetCertExtensionGithubWorkflowRef(); githubWorkflowRef != "" {
					ss.Optional[cosign.CertExtensionMap[cosign.CertExtensionGithubWorkflowRef]] = githubWorkflowRef
					ss.Optional[cosign.CertExtensionGithubWorkflowRef] = githubWorkflowRef
				}
			}
			if bundle, err := sig.Bundle(); err == nil && bundle != nil {
				if ss.Optional == nil {
					ss.Optional = make(map[string]any)
				}
				ss.Optional["Bundle"] = bundle
			}
			if rfc3161Timestamp, err := sig.RFC3161Timestamp(); err == nil && rfc3161Timestamp != nil {
				if ss.Optional == nil {
					ss.Optional = make(map[string]any)
				}
				ss.Optional["RFC3161Timestamp"] = rfc3161Timestamp
			}

			outputKeys = append(outputKeys, ss)
		}

		b, err := json.Marshal(outputKeys)
		if err != nil {
			fmt.Println("error when generating the output:", err.Error())
			return
		}

		fmt.Printf("\n%s\n", string(b))
	}
}

// No trusted root is needed if verification doesn't require Rekor or
// signed timestamps, and a key is explicitly provided instead of using
// a Fulcio certificate either via a key or security key.
// Transparent v2 PQC bundles always require a trusted root, so PQCOnly disables offline-key bypass.
func verifyOfflineWithKey(keyRef string, sk bool, co *cosign.CheckOpts) bool {
	if co == nil || co.PQCOnly {
		return false
	}
	return (keyRef != "" || sk) && co.IgnoreTlog && !co.UseSignedTimestamps && co.TimestampThreshold <= 0
}
