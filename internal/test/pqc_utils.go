// Copyright 2027 The Sigstore Authors.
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

package test

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	tsx509 "github.com/sigstore/timestamp-authority/v2/pkg/x509"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
	"github.com/stretchr/testify/require"
)

// StartMLDSATimestampAuthority starts a local RFC 3161 timestamp authority with an
// ML-DSA certificate chain. Its URL is in the returned URI.
func StartMLDSATimestampAuthority(t testing.TB) *root.SigstoreTimestampingAuthority {
	t.Helper()
	rootCert, rootKey, err := testutils.GenerateMLDSARootCa()
	require.NoError(t, err)
	intermediate, intermediateKey, err := testutils.GenerateMLDSASubordinateCa(rootCert, rootKey)
	require.NoError(t, err)
	leaf, leafKey, err := testutils.GenerateMLDSALeafCert(intermediate, intermediateKey)
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := (&timestamp.Timestamp{
			HashAlgorithm: req.HashAlgorithm,
			HashedMessage: req.HashedMessage,
			Time:          time.Now(),
			Policy:        tsx509.PolicyOIDPQC,
		}).CreateResponseWithOpts(leaf, leafKey, crypto.SHA512)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return &root.SigstoreTimestampingAuthority{
		Root:          rootCert,
		Intermediates: []*x509.Certificate{intermediate},
		Leaf:          leaf,
		URI:           srv.URL,
	}
}

const (
	// PQCIdentity is the email address in certificates from MLDSACertificateAuthority.
	PQCIdentity = "foo@example.com"
	// PQCIssuer is the OIDC issuer in certificates from MLDSACertificateAuthority.
	PQCIssuer = "https://issuer.example.com"
)

// MLDSACertificateAuthority is a local Fulcio instance with an ML-DSA certificate chain.
type MLDSACertificateAuthority struct {
	root.FulcioCertificateAuthority
	intermediateKey *mldsa.PrivateKey
}

// StartMLDSACertificateAuthority starts a local Fulcio instance. It doesn't check
// identity tokens, and always issues certificates for PQCIdentity.
func StartMLDSACertificateAuthority(t testing.TB) *MLDSACertificateAuthority {
	t.Helper()
	caTemplate := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	rootTemplate := caTemplate(1, "PQC root")
	rootCert, err := createCertificate(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	require.NoError(t, err)
	intermediateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	intermediate, err := createCertificate(caTemplate(2, "PQC intermediate"), rootCert, intermediateKey.Public(), rootKey)
	require.NoError(t, err)

	ca := &MLDSACertificateAuthority{
		FulcioCertificateAuthority: root.FulcioCertificateAuthority{
			Root:          rootCert,
			Intermediates: []*x509.Certificate{intermediate},
		},
		intermediateKey: intermediateKey,
	}
	srv := httptest.NewServer(http.HandlerFunc(ca.serveSigningCert))
	t.Cleanup(srv.Close)
	ca.URI = srv.URL
	return ca
}

// Issue returns a certificate for the key, with any additional extensions.
func (ca *MLDSACertificateAuthority) Issue(pub crypto.PublicKey, extensions ...pkix.Extension) (*x509.Certificate, error) {
	issuer, err := asn1.MarshalWithParams(PQCIssuer, "utf8")
	if err != nil {
		return nil, err
	}
	return createCertificate(&x509.Certificate{
		SerialNumber:   big.NewInt(3),
		EmailAddresses: []string{PQCIdentity},
		NotBefore:      time.Now().Add(-time.Minute),
		NotAfter:       time.Now().Add(10 * time.Minute),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: append([]pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, // OIDC issuer (v2)
			Value: issuer,
		}}, extensions...),
	}, ca.Intermediates[0], pub, ca.intermediateKey)
}

// Service returns the certificate authority's entry for a signing config.
func (ca *MLDSACertificateAuthority) Service() root.Service {
	return root.Service{URL: ca.URI, MajorAPIVersion: 1, ValidityPeriodStart: time.Now().Add(-time.Hour)}
}

func (ca *MLDSACertificateAuthority) serveSigningCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKeyRequest struct {
			PublicKey struct {
				Content string `json:"content"`
			} `json:"publicKey"`
		} `json:"publicKeyRequest"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pub, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(req.PublicKeyRequest.PublicKey.Content))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cert, err := ca.Issue(pub)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	chain := make([]string, 0, 3)
	for _, c := range []*x509.Certificate{cert, ca.Intermediates[0], ca.Root} {
		chain = append(chain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"signedCertificateEmbeddedSct": map[string]any{"chain": map[string]any{"certificates": chain}},
	})
}

// FakeIdentityToken returns a token for PQCIdentity that has an invalid signature.
func FakeIdentityToken() string {
	encode := base64.RawURLEncoding.EncodeToString
	claims := fmt.Sprintf(`{"iss":%q,"sub":%q,"email":%q,"email_verified":true}`, PQCIssuer, PQCIdentity, PQCIdentity)
	return encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(claims)) + "." + encode([]byte("signature"))
}

// NewUnloggedSigningConfig returns a signing config without a transparency log that
// uses every given timestamp authority.
func NewUnloggedSigningConfig(t testing.TB, tsaURLs ...string) *root.SigningConfig {
	t.Helper()
	services := make([]root.Service, 0, len(tsaURLs))
	for _, url := range tsaURLs {
		services = append(services, root.Service{
			URL:                 url,
			MajorAPIVersion:     1,
			ValidityPeriodStart: time.Now().Add(-time.Hour),
			Operator:            url,
		})
	}
	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02, nil, nil,
		nil, root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ALL},
		services, root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ALL},
	)
	require.NoError(t, err)
	return sc
}
