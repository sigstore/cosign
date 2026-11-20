// Copyright 2026 The Sigstore Authors.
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

package bundle

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/sigstore/cosign/v4/internal/test"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

func TestLocalCertChainProvider_GetCertificateChain(t *testing.T) {
	rootCert, rootKey, err := test.GenerateRootCa()
	if err != nil {
		t.Fatalf("GenerateRootCa: %v", err)
	}
	subCert, subKey, err := test.GenerateSubordinateCa(rootCert, rootKey)
	if err != nil {
		t.Fatalf("GenerateSubordinateCa: %v", err)
	}
	leafCert, _, err := test.GenerateLeafCert("subject@mail.com", "oidc-issuer", subCert, subKey)
	if err != nil {
		t.Fatalf("GenerateLeafCert: %v", err)
	}

	leafPEM, err := cryptoutils.MarshalCertificateToPEM(leafCert)
	if err != nil {
		t.Fatalf("MarshalCertificateToPEM: %v", err)
	}
	rootPEM, err := cryptoutils.MarshalCertificateToPEM(rootCert)
	if err != nil {
		t.Fatalf("MarshalCertificateToPEM: %v", err)
	}
	subAndRootPEM, err := cryptoutils.MarshalCertificatesToPEM([]*x509.Certificate{subCert, rootCert})
	if err != nil {
		t.Fatalf("MarshalCertificatesToPEM: %v", err)
	}
	leafSubAndRootPEM, err := cryptoutils.MarshalCertificatesToPEM([]*x509.Certificate{leafCert, subCert, rootCert})
	if err != nil {
		t.Fatalf("MarshalCertificatesToPEM: %v", err)
	}

	testCases := []struct {
		name      string
		cert      []byte
		chain     []byte
		wantDER   [][]byte
		wantError bool
	}{
		{
			name:    "leaf with root-only chain drops the self-signed root",
			cert:    leafPEM,
			chain:   rootPEM,
			wantDER: [][]byte{leafCert.Raw},
		},
		{
			name:    "leaf with sub and root chain drops the self-signed root",
			cert:    leafPEM,
			chain:   subAndRootPEM,
			wantDER: [][]byte{leafCert.Raw, subCert.Raw},
		},
		{
			name:    "leaf already present in chain is deduped and root is dropped",
			cert:    leafPEM,
			chain:   leafSubAndRootPEM,
			wantDER: [][]byte{leafCert.Raw, subCert.Raw},
		},
		{
			name:      "invalid leaf PEM",
			cert:      []byte("not a pem"),
			chain:     rootPEM,
			wantError: true,
		},
		{
			name:      "invalid chain PEM",
			cert:      leafPEM,
			chain:     []byte("not a pem"),
			wantError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &localCertChainProvider{cert: tc.cert, chain: tc.chain}
			got, err := provider.GetCertificateChain(context.Background(), nil, nil)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.wantDER) {
				t.Fatalf("expected %d certs, got %d", len(tc.wantDER), len(got))
			}
			for i := range got {
				if !bytes.Equal(got[i], tc.wantDER[i]) {
					t.Errorf("cert at index %d does not match expected DER", i)
				}
			}
		})
	}
}

func TestSignData_KeySelfVerification(t *testing.T) {
	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02,
		nil,
		nil,
		nil,
		root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY},
		nil,
		root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY},
	)
	if err != nil {
		t.Fatalf("creating empty signing config: %v", err)
	}

	// Non-nil TrustedMaterial enables post-signing self-verification.
	baseTM := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
		return nil, errors.New("not used directly")
	})

	testCases := []struct {
		name string
		alg  protocommon.PublicKeyDetails
	}{
		{name: "Ed25519ph", alg: protocommon.PublicKeyDetails_PKIX_ED25519_PH},
		{name: "ECDSA P-256", alg: protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256},
		{name: "ECDSA P-384", alg: protocommon.PublicKeyDetails_PKIX_ECDSA_P384_SHA_384},
		{name: "RSA PKCS1v15 2048", alg: protocommon.PublicKeyDetails_PKIX_RSA_PKCS1V15_2048_SHA256},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := sign.NewEphemeralKeypair(&sign.EphemeralKeypairOptions{Algorithm: tc.alg})
			if err != nil {
				t.Fatalf("creating ephemeral keypair: %v", err)
			}
			content := &sign.PlainData{DataReader: bytes.NewReader([]byte("hello world"))}
			bundleBytes, err := SignData(t.Context(), content, kp, "", nil, nil, sc, baseTM, SignOptions{})
			if err != nil {
				t.Fatalf("SignData failed: %v", err)
			}
			if len(bundleBytes) == 0 {
				t.Fatal("expected non-empty bundle JSON")
			}
		})
	}
}

func TestVerifyTrustedMaterialPublicKeyVerifiers(t *testing.T) {
	t.Run("nil keyTrustedMaterial", func(t *testing.T) {
		v := &verifyTrustedMaterial{}
		if got := v.PublicKeyVerifiers(); got != nil {
			t.Fatalf("expected nil verifiers, got %v", got)
		}
		if _, err := v.PublicKeyVerifier("hint"); err == nil {
			t.Fatal("expected error from PublicKeyVerifier when keyTrustedMaterial is nil")
		}
	})

	t.Run("delegates to keyTrustedMaterial", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey: %v", err)
		}
		verifier, err := signature.LoadDefaultVerifier(priv.Public())
		if err != nil {
			t.Fatalf("LoadDefaultVerifier: %v", err)
		}
		key := root.NewExpiringKey(verifier, time.Time{}, time.Time{})
		v := &verifyTrustedMaterial{
			keyTrustedMaterial: root.NewTrustedPublicKeyVerifiers(key),
		}

		verifiers := v.PublicKeyVerifiers()
		if len(verifiers) != 1 {
			t.Fatalf("expected 1 verifier, got %d", len(verifiers))
		}
		if verifiers[0] != key {
			t.Fatalf("expected delegated verifier to match original key")
		}
	})
}
