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

package options

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

func TestInitializeOptionsFlags(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantErr       string
		wantClassical bool
		wantPQC       bool
	}{
		{
			name: "no flags",
		},
		{
			name:          "explicit mirror is detected even when it equals the default",
			args:          []string{"--mirror", "https://tuf-repo-cdn.sigstore.dev"},
			wantClassical: true,
		},
		{
			name: "staging alone succeeds",
			args: []string{"--staging"},
		},
		{
			name:          "mirror and root together succeed",
			args:          []string{"--mirror", "https://example.com", "--root", "root.json"},
			wantClassical: true,
		},
		{
			name:          "root alone selects classical",
			args:          []string{"--root", "root.json"},
			wantClassical: true,
		},
		{
			name:    "pqc mirror and root together succeed",
			args:    []string{"--pqc-mirror", "https://pqc.example.com", "--pqc-root", "pqc-root.json"},
			wantPQC: true,
		},
		{
			name:          "classical and pqc flags together succeed",
			args:          []string{"--mirror", "https://example.com", "--root", "root.json", "--pqc-mirror", "https://pqc.example.com", "--pqc-root", "pqc-root.json", "--pqc-root-checksum", "abc"},
			wantClassical: true,
			wantPQC:       true,
		},
		{
			name:    "staging and mirror conflict",
			args:    []string{"--staging", "--mirror", "https://example.com"},
			wantErr: "none of the others can be",
		},
		{
			name:    "staging and root conflict",
			args:    []string{"--staging", "--root", "root.json"},
			wantErr: "none of the others can be",
		},
		{
			name:    "staging and pqc-mirror conflict",
			args:    []string{"--staging", "--pqc-mirror", "https://pqc.example.com"},
			wantErr: "none of the others can be",
		},
		{
			name:    "staging and pqc-root conflict",
			args:    []string{"--staging", "--pqc-root", "pqc-root.json"},
			wantErr: "none of the others can be",
		},
		{
			name:    "staging and pqc-root-checksum conflict",
			args:    []string{"--staging", "--pqc-root-checksum", "abc"},
			wantErr: "none of the others can be",
		},
		{
			name:    "experimental-pqc-staging is not a flag",
			args:    []string{"--experimental-pqc-staging"},
			wantErr: "unknown flag",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := &InitializeOptions{}
			cmd := &cobra.Command{
				Use:           "initialize",
				SilenceUsage:  true,
				SilenceErrors: true,
				RunE:          func(_ *cobra.Command, _ []string) error { return nil },
			}
			o.AddFlags(cmd)
			assert.Equal(t, "https://tuf-repo-cdn.sigstore.dev", o.Mirror)
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.wantClassical, o.ClassicalSet(cmd))
			assert.Equal(t, tc.wantPQC, o.PQCSet(cmd))
		})
	}
}
