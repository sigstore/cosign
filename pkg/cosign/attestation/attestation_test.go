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

package attestation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestGenerateStatement(t *testing.T) {
	fixedTime := time.Date(2024, 3, 11, 10, 0, 0, 0, time.UTC)
	opts := GenerateOpts{
		Digest: "abcdef123456",
		Repo:   "test-repo",
		Time:   func() time.Time { return fixedTime },
	}

	tests := []struct {
		name      string
		predType  string
		predicate string
		wantJSON  string
	}{
		{
			name:      "custom",
			predType:  "custom",
			predicate: "some data",
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cosign.sigstore.dev/attestation/v1","predicate":{"Data":"some data","Timestamp":"2024-03-11T10:00:00Z"}}`,
		},
		{
			name:      "custom type",
			predType:  "https://example.com/predicate/v1",
			predicate: `{"key":"value"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://example.com/predicate/v1","predicate":{"key":"value"}}`,
		},
		{
			name:      "custom empty string",
			predType:  "custom",
			predicate: "",
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cosign.sigstore.dev/attestation/v1","predicate":{"Data":"","Timestamp":"2024-03-11T10:00:00Z"}}`,
		},
		{
			name:      "spdx string",
			predType:  "spdx",
			predicate: "SPDX-data",

			wantJSON: `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://spdx.dev/Document","predicate":"SPDX-data"}`,
		},
		{
			name:      "spdx string multi-line",
			predType:  "spdx",
			predicate: "SPDXVersion: SPDX-2.3\\nDataLicense: CC0-1.0\\nDocumentName: Test",
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://spdx.dev/Document","predicate":"SPDXVersion: SPDX-2.3\\nDataLicense: CC0-1.0\\nDocumentName: Test"}`,
		},
		{
			name:      "spdx json",
			predType:  "spdxjson",
			predicate: `{"spdxVersion":"SPDX-2.3"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://spdx.dev/Document","predicate":{"spdxVersion":"SPDX-2.3"}}`,
		},
		{
			name:     "spdx json complex",
			predType: "spdxjson",
			predicate: `{
				"spdxVersion": "SPDX-2.3",
				"dataLicense": "CC0-1.0",
				"SPDXID": "SPDXRef-DOCUMENT",
				"name": "Test Document",
				"documentNamespace": "http://example.com/spdx/TestDocument",
				"creationInfo": {
					"creators": ["Person: John Doe"],
					"created": "2024-03-11T10:00:00Z"
				}
			}`,
			wantJSON: `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://spdx.dev/Document","predicate":{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"Test Document","documentNamespace":"http://example.com/spdx/TestDocument","creationInfo":{"creators":["Person: John Doe"],"created":"2024-03-11T10:00:00Z"}}}`,
		},
		{
			name:      "cyclonedx",
			predType:  "cyclonedx",
			predicate: `{"bomFormat":"CycloneDX"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cyclonedx.org/bom","predicate":{"bomFormat":"CycloneDX"}}`,
		},
		{
			name:     "cyclonedx complex",
			predType: "cyclonedx",
			predicate: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.4",
				"version": 1,
				"metadata": {
					"timestamp": "2024-03-11T10:00:00Z",
					"tools": [
						{
							"vendor": "Test Vendor",
							"name": "Test Tool",
							"version": "1.0.0"
						}
					]
				},
				"components": []
			}`,
			wantJSON: `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cyclonedx.org/bom","predicate":{"bomFormat":"CycloneDX","specVersion":"1.4","version":1,"metadata":{"timestamp":"2024-03-11T10:00:00Z","tools":[{"vendor":"Test Vendor","name":"Test Tool","version":"1.0.0"}]},"components":[]}}`,
		},
		{
			name:      "link",
			predType:  "link",
			predicate: `{"_type":"link","name":"test-link","command":["cmd"],"materials":{"hash":{"sha256":"123"}},"products":{"hash":{"sha256":"456"}},"byproducts":{"command":"test"},"environment":{"env":"test"}}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://in-toto.io/Link/v1", "predicate":{"_type":"link","name":"test-link","command":["cmd"],"materials":{"hash":{"sha256":"123"}},"products":{"hash":{"sha256":"456"}},"byproducts":{"command":"test"},"environment":{"env":"test"}}}`,
		},
		{
			name:      "link minimal",
			predType:  "link",
			predicate: `{"_type":"link","name":"minimal-link","command":["do"],"materials":{},"products":{},"byproducts":{},"environment":{"env":"test"}}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://in-toto.io/Link/v1", "predicate":{"_type":"link","name":"minimal-link","command":["do"],"materials":{},"products":{},"byproducts":{},"environment":{"env":"test"}}}`,
		},
		{
			name:      "vuln",
			predType:  "vuln",
			predicate: `{"invocation":{"parameters":"foo=bar","uri":"test-uri","event_id":"123","builder.id":"456"},"scanner":{"uri":"test-scanner","version":"2","db":{"uri":"test-db-uri","version":"3"},"result":"passed"},"metadata":{"scanStartedOn":"2024-03-11T10:00:00Z","scanFinishedOn":"2024-03-11T10:05:00Z"}}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cosign.sigstore.dev/attestation/vuln/v1","predicate":{"invocation":{"parameters":"foo=bar","uri":"test-uri","event_id":"123","builder.id":"456"},"scanner":{"uri":"test-scanner","version":"2","db":{"uri":"test-db-uri","version":"3"},"result":"passed"},"metadata":{"scanStartedOn":"2024-03-11T10:00:00Z","scanFinishedOn":"2024-03-11T10:05:00Z"}}}`,
		},
		{
			name:      "vuln minimal",
			predType:  "vuln",
			predicate: `{"invocation":{},"scanner":{"uri":"test-scanner"},"metadata":{"scanStartedOn":"2024-03-11T10:00:00Z"}}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://cosign.sigstore.dev/attestation/vuln/v1","predicate":{"invocation":{"parameters":null,"uri":"","event_id":"","builder.id":""},"scanner":{"uri":"test-scanner","version":"","db":{"uri":"","version":""},"result":null},"metadata":{"scanStartedOn":"2024-03-11T10:00:00Z","scanFinishedOn":"0001-01-01T00:00:00Z"}}}`,
		},
		{
			name:      "openvex",
			predType:  "openvex",
			predicate: `{"@context":"https://openvex.dev/ns","@id":"some-id"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://openvex.dev/ns","predicate":{"@context":"https://openvex.dev/ns","@id":"some-id"}}`,
		},
		{
			name:     "openvex complex",
			predType: "openvex",
			predicate: `{
                                "@context": "https://openvex.dev/ns",
                                "@id": "https://example.com/vex/doc-1",
                                "author": "Test Author",
                                "timestamp": "2024-03-11T10:00:00Z",
                                "statements": [
                                        {
                                                "vulnerability": "CVE-2026-5678",
                                                "products": ["pkg:npm/test-package@1.0.0"],
                                                "status": "not_affected"
                                        }
                                ]
                        }`,
			wantJSON: `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://openvex.dev/ns","predicate":{"@context":"https://openvex.dev/ns","@id":"https://example.com/vex/doc-1","author":"Test Author","timestamp":"2024-03-11T10:00:00Z","statements":[{"vulnerability":"CVE-2026-5678","products":["pkg:npm/test-package@1.0.0"],"status":"not_affected"}]}}`,
		},
		{
			name:      "openvex minimal",
			predType:  "openvex",
			predicate: `{"@context":"https://openvex.dev/ns","@id":"some-id"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://openvex.dev/ns","predicate":{"@context":"https://openvex.dev/ns","@id":"some-id"}}`,
		},
		{
			name:      "slsaprovenance",
			predType:  "slsaprovenance",
			predicate: `{"builder":{"id":"2"},"buildType":"test"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"builder":{"id":"2"},"buildType":"test"}}`,
		},
		{
			name:      "slsaprovenance02",
			predType:  "slsaprovenance02",
			predicate: `{"builder":{"id":"2"},"buildType":"test"}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"builder":{"id":"2"},"buildType":"test"}}`,
		},
		{
			name:      "slsaprovenance1",
			predType:  "slsaprovenance1",
			predicate: `{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{"id":"x"}}}`,
			wantJSON:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{"id":"x"}}}}`,
		},
		{
			name:     "slsaprovenance1 complex",
			predType: "slsaprovenance1",
			predicate: `{
                                "buildDefinition": {
                                        "buildType": "https://example.com/Makefile",
                                        "externalParameters": {
                                                "version": "1.0"
                                        },
                                        "internalParameters": {},
                                        "resolvedDependencies": [
                                                {
                                                        "uri": "git+https://example.com/repo.git",
                                                        "digest": {"sha1": "abcdef123456"}
                                                }
                                        ]
                                },
                                "runDetails": {
                                        "builder": {
                                                "id": "https://example.com/builder"
                                        },
                                        "metadata": {
                                                "invocationID": "test-invocation"
                                        },
                                        "byproducts": []
                                }
                        }`,
			wantJSON: `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"https://example.com/Makefile","externalParameters":{"version":"1.0"},"internalParameters":{},"resolvedDependencies":[{"uri":"git+https://example.com/repo.git","digest":{"sha1":"abcdef123456"}}]},"runDetails":{"builder":{"id":"https://example.com/builder"},"metadata":{"invocationId":"test-invocation"}}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts.Type = tt.predType
			opts.Predicate = strings.NewReader(tt.predicate)

			gotStmt, err := GenerateStatement(opts)
			if err != nil {
				t.Fatalf("GenerateStatement() error = %v", err)
			}

			gotJSON, err := gotStmt.MarshalJSON()
			if err != nil {
				t.Fatalf("gotStmt.MarshalJSON() error = %v", err)
			}

			if diff := cmp.Diff(normalizeJSON(t, []byte(tt.wantJSON)), normalizeJSON(t, gotJSON)); diff != "" {
				t.Errorf("GenerateStatement() JSON diff (-want +got): %s", diff)
				t.Logf("GOT JSON: %s", string(gotJSON))
			}
		})
	}
}

func TestGenerateStatementMissingRequiredFields(t *testing.T) {
	opts := GenerateOpts{
		Digest: "abcdef123456",
		Repo:   "test-repo",
	}
	statement02 := `{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://slsa.dev/provenance/v0.2","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicate":{"builder":{"id":"2"},"buildType":"test"}}`
	statement1 := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"test-repo","digest":{"sha256":"abcdef123456"}}],"predicate":{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{"id":"2"}}}}`

	tests := []struct {
		name      string
		predType  string
		predicate string
		wantErr   string
	}{{
		name:      "slsaprovenance empty",
		predType:  "slsaprovenance",
		predicate: `{}`,
		wantErr:   "required field builder missing",
	}, {
		name:      "slsaprovenance without buildType",
		predType:  "slsaprovenance",
		predicate: `{"builder":{"id":"2"}}`,
		wantErr:   "required field buildType missing",
	}, {
		name:      "slsaprovenance full statement",
		predType:  "slsaprovenance",
		predicate: statement02,
		wantErr:   "required field builder missing",
	}, {
		name:      "slsaprovenance02 empty",
		predType:  "slsaprovenance02",
		predicate: `{}`,
		wantErr:   "required field builder missing",
	}, {
		name:      "slsaprovenance1 empty",
		predType:  "slsaprovenance1",
		predicate: `{}`,
		wantErr:   "required field buildDefinition missing",
	}, {
		name:      "slsaprovenance1 without runDetails",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{"buildType":"test"}}`,
		wantErr:   "required field runDetails missing",
	}, {
		name:      "slsaprovenance1 full statement",
		predType:  "slsaprovenance1",
		predicate: statement1,
		wantErr:   "required field buildDefinition missing",
	}, {
		name:      "slsaprovenance null values",
		predType:  "slsaprovenance",
		predicate: `{"builder":null,"buildType":null}`,
		wantErr:   "required field builder missing",
	}, {
		name:      "slsaprovenance empty builder",
		predType:  "slsaprovenance",
		predicate: `{"builder":{},"buildType":"test"}`,
		wantErr:   "required field builder.id missing",
	}, {
		name:      "slsaprovenance empty buildType",
		predType:  "slsaprovenance",
		predicate: `{"builder":{"id":"2"},"buildType":""}`,
		wantErr:   "required field buildType missing",
	}, {
		name:      "slsaprovenance1 null values",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":null,"runDetails":null}`,
		wantErr:   "required field buildDefinition missing",
	}, {
		name:      "slsaprovenance1 empty buildDefinition",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{},"runDetails":{"builder":{"id":"2"}}}`,
		wantErr:   "required field buildDefinition.buildType missing",
	}, {
		name:      "slsaprovenance1 empty runDetails",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{"buildType":"test"},"runDetails":{}}`,
		wantErr:   "required field runDetails.builder.id missing",
	}, {
		name:      "slsaprovenance missing builder with buildType",
		predType:  "slsaprovenance",
		predicate: `{"buildType":"test"}`,
		wantErr:   "required field builder missing",
	}, {
		name:      "slsaprovenance empty builder.id",
		predType:  "slsaprovenance",
		predicate: `{"builder":{"id":""},"buildType":"test"}`,
		wantErr:   "required field builder.id missing",
	}, {
		name:      "slsaprovenance1 missing buildDefinition with runDetails",
		predType:  "slsaprovenance1",
		predicate: `{"runDetails":{"builder":{"id":"2"}}}`,
		wantErr:   "required field buildDefinition missing",
	}, {
		name:      "slsaprovenance1 empty buildDefinition.buildType",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{"buildType":""},"runDetails":{"builder":{"id":"2"}}}`,
		wantErr:   "required field buildDefinition.buildType missing",
	}, {
		name:      "slsaprovenance1 empty runDetails.builder",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{}}}`,
		wantErr:   "required field runDetails.builder.id missing",
	}, {
		name:      "slsaprovenance1 empty runDetails.builder.id",
		predType:  "slsaprovenance1",
		predicate: `{"buildDefinition":{"buildType":"test"},"runDetails":{"builder":{"id":""}}}`,
		wantErr:   "required field runDetails.builder.id missing",
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts.Type = tt.predType
			opts.Predicate = strings.NewReader(tt.predicate)

			_, err := GenerateStatement(opts)
			if err == nil {
				t.Fatal("expected an error, got none")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("wanted %q, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestGenerateStatementNilPredicateReader(t *testing.T) {
	opts := GenerateOpts{
		Type:   "custom",
		Digest: "abcdef123456",
		Repo:   "test-repo",
	}

	_, err := GenerateStatement(opts)
	if err == nil {
		t.Fatal("expected an error, got none")
	}
	if !strings.Contains(err.Error(), "predicate reader cannot be nil") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestGenerateStatementNullPredicate(t *testing.T) {
	fixedTime := time.Date(2024, 3, 11, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		predType string
		wantErr  bool
	}{
		{name: "openvex", predType: "openvex", wantErr: true},
		{name: "cyclonedx", predType: "cyclonedx", wantErr: true},
		{name: "spdxjson", predType: "spdxjson", wantErr: true},
		{name: "custom URI", predType: "https://example.com/custom", wantErr: true},
		{name: "link", predType: "link", wantErr: true},
		// These types treat the predicate as raw bytes, so "null" is accepted
		// as a string payload.
		{name: "custom", predType: "custom", wantErr: false},
		{name: "spdx", predType: "spdx", wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := GenerateOpts{
				Type:      tt.predType,
				Predicate: strings.NewReader("null"),
				Digest:    "abcdef123456",
				Repo:      "test-repo",
				Time:      func() time.Time { return fixedTime },
			}

			stmt, err := GenerateStatement(opts)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error, got none")
				}
				if !strings.Contains(err.Error(), "predicate must be a JSON object, got null") {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			switch tt.predType {
			case "custom":
				data, ok := stmt.Predicate.AsMap()["Data"]
				if !ok || data != "null" {
					t.Errorf("expected Data to be the raw string \"null\", got %v", data)
				}
			case "spdx":
				if stmt.LegacyPredicate == nil || *stmt.LegacyPredicate != "null" {
					t.Errorf("expected LegacyPredicate to be the raw string \"null\", got %v", stmt.LegacyPredicate)
				}
			}
		})
	}
}

func normalizeJSON(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("json.Unmarshal error for: %s %v", string(data), err)
	}
	return v
}
