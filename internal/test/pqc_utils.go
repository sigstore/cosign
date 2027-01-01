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
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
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
