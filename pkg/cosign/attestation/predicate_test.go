//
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

import "testing"

func TestParsePredicateType(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: PredicateCustom, want: CosignCustomProvenanceV01},
		{in: PredicateSLSA, want: "https://slsa.dev/provenance/v0.2"},
		{in: PredicateSLSA1, want: "https://slsa.dev/provenance/v1"},
		{in: PredicateVuln, want: CosignVulnProvenanceV01},
		{in: PredicateOpenVEX, want: OpenVexNamespace},
		{in: "https://example.com/predicate/v1", want: "https://example.com/predicate/v1"},
		{in: "not-a-uri", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParsePredicateType(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParsePredicateType(%q) expected error", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePredicateType(%q) unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParsePredicateType(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
