//
// Copyright 2022 The Sigstore Authors.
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

package policy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	in_toto_attest "github.com/in-toto/attestation/go/v1"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/pkg/cosign/attestation"
	"github.com/sigstore/cosign/v4/pkg/cosign/bundle"
	"github.com/sigstore/cosign/v4/pkg/oci"
	"github.com/sigstore/cosign/v4/pkg/oci/static"
	"google.golang.org/protobuf/encoding/protojson"
)

type failingAttestation struct {
}

func (fa *failingAttestation) Payload() ([]byte, error) {
	return nil, fmt.Errorf("inducing test failure")
}
func (fa *failingAttestation) Annotations() (map[string]string, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Signature() ([]byte, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Base64Signature() (string, error) {
	return "", fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Cert() (*x509.Certificate, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Chain() ([]*x509.Certificate, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Bundle() (*bundle.RekorBundle, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) RFC3161Timestamp() (*bundle.RFC3161Timestamp, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Digest() (v1.Hash, error) {
	return v1.Hash{}, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) DiffID() (v1.Hash, error) {
	return v1.Hash{}, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Compressed() (io.ReadCloser, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Uncompressed() (io.ReadCloser, error) {
	return nil, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) Size() (int64, error) {
	return 0, fmt.Errorf("unimplemented")
}
func (fa *failingAttestation) MediaType() (types.MediaType, error) {
	return types.DockerConfigJSON, fmt.Errorf("unimplemented")
}

var _ oci.Signature = (*failingAttestation)(nil)

const (
	// Result of "echo 'nottotostatement' | base64"
	//	invalidTotoStatement = "bm90dG90b3N0YXRlbWVudAo="
	invalidTotoStatement = `{"payloadType":"application/vnd.in-toto+json","payload":"bm90dG90b3N0YXRlbWVudAo"}`
)

func checkFailure(t *testing.T, want string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("Expected error, got none")
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("Failed to get the expected error of %q, got: %s", want, err)
	}
}

func TestFailures(t *testing.T) {
	tests := []struct {
		payload          string
		predicateType    string
		wantErrSubstring string
	}{{payload: "", wantErrSubstring: "unmarshaling payload data"}, {payload: "{badness", wantErrSubstring: "unmarshaling payload data"},
		{payload: `{"payloadType":"notmarshallable}`, wantErrSubstring: "unmarshaling payload data"},
		{payload: `{"payload":"shou!ln'twork"}`, wantErrSubstring: "decoding payload"},
		{payload: `{"payload":null}`, wantErrSubstring: "payload field is not a string"},
		{payload: `{"payloadType":"finebutnopayload"}`, wantErrSubstring: "could not find payload"},
		{payload: invalidTotoStatement, wantErrSubstring: "decoding payload: illegal base64"},
	}
	for _, tc := range tests {
		att, err := static.NewSignature([]byte(tc.payload), "")
		if err != nil {
			t.Fatal("Failed to create static.NewSignature: ", err)
		}
		predicateType := tc.predicateType
		if predicateType == "" {
			predicateType = "custom"
		}
		_, _, err = AttestationToPayloadJSON(context.TODO(), predicateType, att)
		checkFailure(t, tc.wantErrSubstring, err)
	}
}

// TestMalformedPayload tests various non-predicate specific failures that
// are done even before we start processing the payload.
// This just stands alone since didn't want to complicate above tests with
// constructing different attestations there.
func TestErroringPayload(t *testing.T) {
	// Payload() call fails
	_, _, err := AttestationToPayloadJSON(context.TODO(), "custom", &failingAttestation{})
	checkFailure(t, "inducing test failure", err)
}
func TestAttestationToPayloadJson(t *testing.T) {
	dir := "valid"
	files := getDirFiles(t, dir)
	for _, fileName := range files {
		bytes := readAttestationFromTestFile(t, dir, fileName)
		ociSig, err := static.NewSignature(bytes, "")
		if err != nil {
			t.Fatal("Failed to create static.NewSignature: ", err)
		}
		jsonBytes, gotPredicateType, err := AttestationToPayloadJSON(context.TODO(), fileName, ociSig)
		if err != nil {
			t.Fatalf("Failed to convert : %s", err)
		}
		switch fileName {
		case "custom":
			var intoto in_toto_attest.Statement
			if err := protojson.Unmarshal(jsonBytes, &intoto); err != nil {
				t.Fatalf("[%s] Wanted custom statement, can't unmarshal to it: %v", fileName, err)
			}
			checkPredicateType(t, attestation.CosignCustomProvenanceV01, intoto.PredicateType)
			checkPredicateType(t, gotPredicateType, intoto.PredicateType)
		case "vuln":
			var vulnStatement attestation.CosignVulnStatement
			if err := json.Unmarshal(jsonBytes, &vulnStatement); err != nil {
				t.Fatalf("[%s] Wanted vuln statement, can't unmarshal to it: %v", fileName, err)
			}
			checkPredicateType(t, attestation.CosignVulnProvenanceV01, vulnStatement.PredicateType)
			checkPredicateType(t, gotPredicateType, vulnStatement.PredicateType)
		case "default":
			t.Fatal("non supported predicate file")
		}
	}
}

type myPayloadProvider struct {
	payload []byte
}

func (m *myPayloadProvider) Payload() ([]byte, error) {
	return m.payload, nil
}

// assert that myPayloadProvider implements PayloadProvider
var _ PayloadProvider = &myPayloadProvider{}

// TestPayloadProvider tests that the PayloadProvider interface is working as expected.
func TestPayloadProvider(t *testing.T) {
	// Control: oci.Signature
	attestationBytes := readAttestationFromTestFile(t, "valid", "vuln")
	ociSig, err := static.NewSignature(attestationBytes, "")
	if err != nil {
		t.Fatal("Failed to create static.NewSignature: ", err)
	}
	jsonBytes, gotPredicateType, err := AttestationToPayloadJSON(context.TODO(), "vuln", ociSig)
	if err != nil {
		t.Fatalf("Failed to convert : %s", err)
	}
	if len(jsonBytes) == 0 {
		t.Fatalf("Failed to get jsonBytes")
	}
	if gotPredicateType != attestation.CosignVulnProvenanceV01 {
		t.Fatalf("Did not get expected predicateType, want: %s got: %s", attestation.CosignVulnProvenanceV01, gotPredicateType)
	}

	// Test: myPayloadProvider
	provider := &myPayloadProvider{payload: attestationBytes}
	jsonBytes2, gotPredicateType2, err := AttestationToPayloadJSON(context.TODO(), "vuln", provider)
	if err != nil {
		t.Fatalf("Failed to convert : %s", err)
	}
	if !bytes.Equal(jsonBytes, jsonBytes2) {
		t.Fatalf("Expected same jsonBytes, got different")
	}
	if gotPredicateType != gotPredicateType2 {
		t.Fatalf("Expected same predicateType, got different")
	}
}

func checkPredicateType(t *testing.T, want, got string) {
	t.Helper()
	if want != got {
		t.Errorf("Did not get expected predicateType, want: %s got: %s", want, got)
	}
}

func readAttestationFromTestFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("testdata/%s/%s", dir, name))
	if err != nil {
		t.Fatalf("Failed to read file : %s ReadFile() = %s", name, err)
	}
	return b
}

func getDirFiles(t *testing.T, dir string) []string {
	files, err := os.ReadDir(fmt.Sprintf("testdata/%s", dir))
	if err != nil {
		t.Fatalf("Failed to read dir : %s ReadFile() = %s", dir, err)
	}
	ret := make([]string, 0, len(files))
	for _, file := range files {
		ret = append(ret, file.Name())
	}
	return ret
}

func makeDSSEEnvelope(t *testing.T, rawStatement []byte) oci.Signature {
	t.Helper()
	env, err := json.Marshal(map[string]string{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(rawStatement),
	})
	if err != nil {
		t.Fatalf("marshaling envelope: %v", err)
	}
	sig, err := static.NewSignature(env, "")
	if err != nil {
		t.Fatalf("creating signature: %v", err)
	}
	return sig
}

func TestAttestationToPayloadJSONAliasesPreserveFields(t *testing.T) {
	requiredAliases := []string{
		options.PredicateCustom,
		options.PredicateSLSA,
		options.PredicateSPDX,
		options.PredicateSPDXJSON,
		options.PredicateCycloneDX,
		options.PredicateLink,
		options.PredicateVuln,
	}
	for _, alias := range requiredAliases {
		if _, ok := options.PredicateTypeMap[alias]; !ok {
			t.Fatalf("expected alias %q in options.PredicateTypeMap", alias)
		}
	}

	for alias, predicateURI := range options.PredicateTypeMap {
		t.Run(alias, func(t *testing.T) {
			stmtMap := map[string]any{
				"_type": "https://in-toto.io/Statement/v1",
				"subject": []map[string]any{
					{
						"name":             "example-artifact",
						"uri":              "pkg:generic/example-artifact@1.0.0",
						"downloadLocation": "https://example.com/artifacts/example-artifact-1.0.0.tar.gz",
						"mediaType":        "application/gzip",
						"digest": map[string]string{
							"sha256": "deadbeef",
						},
						"annotations": map[string]any{
							"revoked": true,
							"env":     "prod",
						},
					},
				},
				"predicateType": predicateURI,
				"predicate": map[string]any{
					"extraPolicyField": "deny-me",
					"nested": map[string]any{
						"enforced": true,
					},
				},
			}
			stmtBytes, err := json.Marshal(stmtMap)
			if err != nil {
				t.Fatalf("marshaling statement: %v", err)
			}
			sig := makeDSSEEnvelope(t, stmtBytes)

			aliasPayload, gotAliasType, err := AttestationToPayloadJSON(context.Background(), alias, sig)
			if err != nil {
				t.Fatalf("AttestationToPayloadJSON(%q) unexpected error: %v", alias, err)
			}
			checkPredicateType(t, predicateURI, gotAliasType)

			uriPayload, gotURIType, err := AttestationToPayloadJSON(context.Background(), predicateURI, sig)
			if err != nil {
				t.Fatalf("AttestationToPayloadJSON(%q) unexpected error: %v", predicateURI, err)
			}
			checkPredicateType(t, predicateURI, gotURIType)

			if !bytes.Equal(aliasPayload, uriPayload) {
				t.Fatalf("payload mismatch between alias %q and URI %q:\nalias: %s\nuri:   %s",
					alias, predicateURI, aliasPayload, uriPayload)
			}

			var parsedStmt in_toto_attest.Statement
			if err := protojson.Unmarshal(aliasPayload, &parsedStmt); err != nil {
				t.Fatalf("protojson.Unmarshal failed for alias %q: %v", alias, err)
			}
			if parsedStmt.Type != "https://in-toto.io/Statement/v1" {
				t.Errorf("expected _type to be preserved, got %q", parsedStmt.Type)
			}

			var got map[string]any
			if err := json.Unmarshal(aliasPayload, &got); err != nil {
				t.Fatalf("json.Unmarshal failed: %v", err)
			}
			if got["_type"] != "https://in-toto.io/Statement/v1" {
				t.Errorf("expected _type in JSON, got %v", got["_type"])
			}

			subjects, ok := got["subject"].([]any)
			if !ok || len(subjects) != 1 {
				t.Fatalf("expected 1 subject, got %v", got["subject"])
			}
			subj, ok := subjects[0].(map[string]any)
			if !ok {
				t.Fatalf("expected subject map, got %T", subjects[0])
			}
			if subj["uri"] != "pkg:generic/example-artifact@1.0.0" {
				t.Errorf("expected subject.uri preserved, got %v", subj["uri"])
			}
			if subj["downloadLocation"] != "https://example.com/artifacts/example-artifact-1.0.0.tar.gz" {
				t.Errorf("expected subject.downloadLocation preserved, got %v", subj["downloadLocation"])
			}
			if subj["mediaType"] != "application/gzip" {
				t.Errorf("expected subject.mediaType preserved, got %v", subj["mediaType"])
			}
			annotations, ok := subj["annotations"].(map[string]any)
			if !ok {
				t.Fatalf("expected subject.annotations preserved, got %v", subj["annotations"])
			}
			if annotations["revoked"] != true || annotations["env"] != "prod" {
				t.Errorf("unexpected subject.annotations: %v", annotations)
			}

			predicate, ok := got["predicate"].(map[string]any)
			if !ok {
				t.Fatalf("expected predicate map, got %v", got["predicate"])
			}
			if predicate["extraPolicyField"] != "deny-me" {
				t.Errorf("expected predicate.extraPolicyField preserved, got %v", predicate["extraPolicyField"])
			}
			nested, ok := predicate["nested"].(map[string]any)
			if !ok || nested["enforced"] != true {
				t.Errorf("expected predicate.nested.enforced preserved, got %v", predicate["nested"])
			}
		})
	}
}

func TestAttestationToPayloadJSONBoundaryAndMismatch(t *testing.T) {
	validStmt := []byte(`{` +
		`"_type":"https://in-toto.io/Statement/v1",` +
		`"predicateType":"https://cosign.sigstore.dev/attestation/vuln/v1",` +
		`"predicate":{"scanner":{"uri":"https://example.com/scanner"}}` +
		`}`)
	validSig := makeDSSEEnvelope(t, validStmt)

	_, _, err := AttestationToPayloadJSON(context.Background(), "", validSig)
	checkFailure(t, "missing predicate type", err)

	badStmtSig := makeDSSEEnvelope(t, []byte(`{"unknownTopLevelField":true}`))
	_, _, err = AttestationToPayloadJSON(context.Background(), options.PredicateVuln, badStmtSig)
	checkFailure(t, "unmarshal in-toto statement", err)

	payload, gotType, err := AttestationToPayloadJSON(context.Background(), options.PredicateLink, validSig)
	if err != nil {
		t.Fatalf("expected nil error on predicate mismatch, got: %v", err)
	}
	if len(payload) != 0 {
		t.Fatalf("expected empty payload on predicate mismatch, got: %s", payload)
	}
	checkPredicateType(t, attestation.CosignVulnProvenanceV01, gotType)
}

func TestAttestationToPayloadJSONRejectsMalformedTypedPredicates(t *testing.T) {
	malformedSLSA := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"builder":[]}}`
	malformedVuln := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://cosign.sigstore.dev/attestation/vuln/v1","predicate":{"scanner":[]}}`
	malformedLink := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://in-toto.io/Link/v1","predicate":{"command":"not-a-slice"}}`

	tests := []struct {
		name          string
		predicateType string
		rawStatement  string
		wantErr       string
		wantGotType   string
	}{
		{
			name:          "slsaprovenance alias",
			predicateType: options.PredicateSLSA,
			rawStatement:  malformedSLSA,
			wantErr:       "unmarshaling ProvenanceStatementSLSA02",
			wantGotType:   "https://slsa.dev/provenance/v0.2",
		},
		{
			name:          "slsaprovenance02 alias",
			predicateType: options.PredicateSLSA02,
			rawStatement:  malformedSLSA,
			wantErr:       "unmarshaling ProvenanceStatementSLSA02",
			wantGotType:   "https://slsa.dev/provenance/v0.2",
		},
		{
			name:          "slsa v0.2 URI",
			predicateType: "https://slsa.dev/provenance/v0.2",
			rawStatement:  malformedSLSA,
			wantErr:       "unmarshaling ProvenanceStatementSLSA02",
			wantGotType:   "https://slsa.dev/provenance/v0.2",
		},
		{
			name:          "vuln alias",
			predicateType: options.PredicateVuln,
			rawStatement:  malformedVuln,
			wantErr:       "unmarshaling CosignVulnStatement",
			wantGotType:   attestation.CosignVulnProvenanceV01,
		},
		{
			name:          "vuln URI",
			predicateType: attestation.CosignVulnProvenanceV01,
			rawStatement:  malformedVuln,
			wantErr:       "unmarshaling CosignVulnStatement",
			wantGotType:   attestation.CosignVulnProvenanceV01,
		},
		{
			name:          "link alias",
			predicateType: options.PredicateLink,
			rawStatement:  malformedLink,
			wantErr:       "unmarshaling LinkStatement",
			wantGotType:   "https://in-toto.io/Link/v1",
		},
		{
			name:          "link URI",
			predicateType: "https://in-toto.io/Link/v1",
			rawStatement:  malformedLink,
			wantErr:       "unmarshaling LinkStatement",
			wantGotType:   "https://in-toto.io/Link/v1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig := makeDSSEEnvelope(t, []byte(tc.rawStatement))
			payload, gotType, err := AttestationToPayloadJSON(context.Background(), tc.predicateType, sig)
			checkFailure(t, tc.wantErr, err)
			if payload != nil {
				t.Fatalf("expected nil payload on error, got: %s", payload)
			}
			checkPredicateType(t, tc.wantGotType, gotType)
		})
	}
}

func TestAttestationToPayloadJSONPopulatedTypedPredicatesPreserveExtraFields(t *testing.T) {
	tests := []struct {
		name         string
		alias        string
		predicateURI string
		predicate    map[string]any
		checkTyped   func(t *testing.T, pred map[string]any)
	}{
		{
			name:         "slsaprovenance",
			alias:        options.PredicateSLSA,
			predicateURI: "https://slsa.dev/provenance/v0.2",
			predicate: map[string]any{
				"builder":          map[string]any{"id": "https://example.com/builder"},
				"buildType":        "https://example.com/buildType/v1",
				"extraPolicyField": "deny-me",
			},
			checkTyped: func(t *testing.T, pred map[string]any) {
				t.Helper()
				builder, ok := pred["builder"].(map[string]any)
				if !ok || builder["id"] != "https://example.com/builder" {
					t.Errorf("expected builder.id preserved, got %v", pred["builder"])
				}
			},
		},
		{
			name:         "vuln",
			alias:        options.PredicateVuln,
			predicateURI: attestation.CosignVulnProvenanceV01,
			predicate: map[string]any{
				"scanner":          map[string]any{"uri": "https://example.com/scanner", "version": "1.2.3"},
				"extraPolicyField": "deny-me",
			},
			checkTyped: func(t *testing.T, pred map[string]any) {
				t.Helper()
				scanner, ok := pred["scanner"].(map[string]any)
				if !ok || scanner["uri"] != "https://example.com/scanner" {
					t.Errorf("expected scanner.uri preserved, got %v", pred["scanner"])
				}
			},
		},
		{
			name:         "link",
			alias:        options.PredicateLink,
			predicateURI: "https://in-toto.io/Link/v1",
			predicate: map[string]any{
				"_type":            "link",
				"name":             "build-step",
				"command":          []string{"make", "build"},
				"extraPolicyField": "deny-me",
			},
			checkTyped: func(t *testing.T, pred map[string]any) {
				t.Helper()
				cmd, ok := pred["command"].([]any)
				if !ok || len(cmd) != 2 || cmd[0] != "make" {
					t.Errorf("expected command preserved, got %v", pred["command"])
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stmtMap := map[string]any{
				"_type": "https://in-toto.io/Statement/v1",
				"subject": []map[string]any{
					{
						"name": "example-artifact",
						"uri":  "pkg:generic/example-artifact@1.0.0",
						"digest": map[string]string{
							"sha256": "deadbeef",
						},
						"annotations": map[string]any{
							"revoked": true,
						},
					},
				},
				"predicateType": tc.predicateURI,
				"predicate":     tc.predicate,
			}
			stmtBytes, err := json.Marshal(stmtMap)
			if err != nil {
				t.Fatalf("marshaling statement: %v", err)
			}
			sig := makeDSSEEnvelope(t, stmtBytes)

			aliasPayload, gotAliasType, err := AttestationToPayloadJSON(context.Background(), tc.alias, sig)
			if err != nil {
				t.Fatalf("AttestationToPayloadJSON(%q) unexpected error: %v", tc.alias, err)
			}
			checkPredicateType(t, tc.predicateURI, gotAliasType)

			uriPayload, gotURIType, err := AttestationToPayloadJSON(context.Background(), tc.predicateURI, sig)
			if err != nil {
				t.Fatalf("AttestationToPayloadJSON(%q) unexpected error: %v", tc.predicateURI, err)
			}
			checkPredicateType(t, tc.predicateURI, gotURIType)

			if !bytes.Equal(aliasPayload, uriPayload) {
				t.Fatalf("payload mismatch between alias %q and URI %q", tc.alias, tc.predicateURI)
			}

			var got map[string]any
			if err := json.Unmarshal(aliasPayload, &got); err != nil {
				t.Fatalf("json.Unmarshal failed: %v", err)
			}
			if got["_type"] != "https://in-toto.io/Statement/v1" {
				t.Errorf("expected _type preserved, got %v", got["_type"])
			}
			subjects, ok := got["subject"].([]any)
			if !ok || len(subjects) != 1 {
				t.Fatalf("expected 1 subject, got %v", got["subject"])
			}
			subj, ok := subjects[0].(map[string]any)
			if !ok || subj["uri"] != "pkg:generic/example-artifact@1.0.0" {
				t.Errorf("expected subject.uri preserved, got %v", subjects[0])
			}
			annotations, ok := subj["annotations"].(map[string]any)
			if !ok || annotations["revoked"] != true {
				t.Errorf("expected subject.annotations preserved, got %v", subj["annotations"])
			}
			predicate, ok := got["predicate"].(map[string]any)
			if !ok {
				t.Fatalf("expected predicate map, got %v", got["predicate"])
			}
			if predicate["extraPolicyField"] != "deny-me" {
				t.Errorf("expected predicate.extraPolicyField preserved, got %v", predicate["extraPolicyField"])
			}
			tc.checkTyped(t, predicate)
		})
	}
}
