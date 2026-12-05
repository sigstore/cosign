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

package options

import (
	"strings"
	"testing"

	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/spf13/cobra"
)

func TestResolveThresholds(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		args                   []string
		wantRekorThreshold     int
		wantTimestampThreshold int
		wantErr                bool
	}{
		{
			name:               "defaults",
			wantRekorThreshold: 1, wantTimestampThreshold: 0,
		},
		{
			name:               "rekor threshold 0",
			args:               []string{"--rekor-threshold=0"},
			wantRekorThreshold: 0, wantTimestampThreshold: 0,
		},
		{
			name:               "rekor threshold 2",
			args:               []string{"--rekor-threshold=2"},
			wantRekorThreshold: 2, wantTimestampThreshold: 0,
		},
		{
			name:               "timestamp threshold 1",
			args:               []string{"--timestamp-threshold=1"},
			wantRekorThreshold: 1, wantTimestampThreshold: 1,
		},
		{
			name:               "timestamp threshold 0",
			args:               []string{"--timestamp-threshold=0"},
			wantRekorThreshold: 1, wantTimestampThreshold: 0,
		},
		{
			name:    "negative rekor threshold",
			args:    []string{"--rekor-threshold=-1"},
			wantErr: true,
		},
		{
			name:    "negative timestamp threshold",
			args:    []string{"--timestamp-threshold=-1"},
			wantErr: true,
		},
		{
			name:    "removed insecure-ignore-tlog",
			args:    []string{"--insecure-ignore-tlog"},
			wantErr: true,
		},
		{
			name:    "removed use-signed-timestamps",
			args:    []string{"--use-signed-timestamps"},
			wantErr: true,
		},
		{
			name:    "removed private-infrastructure",
			args:    []string{"--private-infrastructure"},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &CommonVerifyOptions{}
			cmd := &cobra.Command{}
			o.AddFlags(cmd)
			err := cmd.ParseFlags(tc.args)
			if err == nil {
				err = o.ResolveThresholds(cmd.Flags())
			}
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if o.RekorThreshold != tc.wantRekorThreshold {
				t.Errorf("RekorThreshold = %d, want %d", o.RekorThreshold, tc.wantRekorThreshold)
			}
			if o.TimestampThreshold != tc.wantTimestampThreshold {
				t.Errorf("TimestampThreshold = %d, want %d", o.TimestampThreshold, tc.wantTimestampThreshold)
			}
		})
	}
}

func TestResolveThresholdsRemovedEnv(t *testing.T) {
	for _, tc := range []struct {
		name         string
		value        string
		wantContains string
	}{
		{"COSIGN_INSECURE_IGNORE_TLOG", "true", "COSIGN_REKOR_THRESHOLD=0"},
		{"COSIGN_PRIVATE_INFRASTRUCTURE", "true", "COSIGN_REKOR_THRESHOLD=0"},
		{"COSIGN_USE_SIGNED_TIMESTAMPS", "true", "COSIGN_TIMESTAMP_THRESHOLD=1"},
		{"SIGSTORE_CT_LOG_PUBLIC_KEY_FILE", "/path/to/ctfe.pub", "--trusted-root"},
		{"SIGSTORE_ROOT_FILE", "/path/to/root.pem", "--trusted-root"},
		{"SIGSTORE_REKOR_PUBLIC_KEY", "/path/to/rekor.pub", "--trusted-root"},
		{"SIGSTORE_TSA_CERTIFICATE_FILE", "/path/to/tsa.pem", "--trusted-root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			o := &CommonVerifyOptions{}
			cmd := &cobra.Command{}
			o.AddFlags(cmd)
			if err := cmd.ParseFlags(nil); err != nil {
				t.Fatal(err)
			}
			err := o.ResolveThresholds(cmd.Flags())
			if err == nil || !strings.Contains(err.Error(), tc.name) || !strings.Contains(err.Error(), tc.wantContains) {
				t.Fatalf("expected error naming %s and %s, got %v", tc.name, tc.wantContains, err)
			}
		})
	}
}

func TestIsRemovedVerifyEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"COSIGN_INSECURE_IGNORE_TLOG", true},
		{"COSIGN_PRIVATE_INFRASTRUCTURE", true},
		{"COSIGN_USE_SIGNED_TIMESTAMPS", true},
		{"SIGSTORE_CT_LOG_PUBLIC_KEY_FILE", true},
		{"SIGSTORE_ROOT_FILE", true},
		{"SIGSTORE_REKOR_PUBLIC_KEY", true},
		{"SIGSTORE_TSA_CERTIFICATE_FILE", true},
		{"SIGSTORE_ID_TOKEN", false},
		{"SIGSTORE_NO_CACHE", false},
		{"COSIGN_REPOSITORY", false},
	} {
		if got := IsRemovedVerifyEnv(tc.name); got != tc.want {
			t.Errorf("IsRemovedVerifyEnv(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCertVerifyOptionsIdentities(t *testing.T) {
	tests := []struct {
		name          string
		opts          CertVerifyOptions
		want          cosign.Identity
		wantErrSubstr string
	}{
		{
			name: "exact identity and exact issuer",
			opts: CertVerifyOptions{
				CertIdentity:   "trusted-builder@example.com",
				CertOidcIssuer: "https://accounts.google.com",
			},
			want: cosign.Identity{
				Subject: "trusted-builder@example.com",
				Issuer:  "https://accounts.google.com",
			},
		},
		{
			name: "regexp identity and regexp issuer",
			opts: CertVerifyOptions{
				CertIdentityRegexp:   ".*@example\\.com$",
				CertOidcIssuerRegexp: "^https://accounts\\.google\\.com$",
			},
			want: cosign.Identity{
				SubjectRegExp: ".*@example\\.com$",
				IssuerRegExp:  "^https://accounts\\.google\\.com$",
			},
		},
		{
			name: "exact identity and regexp issuer",
			opts: CertVerifyOptions{
				CertIdentity:         "trusted-builder@example.com",
				CertOidcIssuerRegexp: "^https://accounts\\.google\\.com$",
			},
			want: cosign.Identity{
				Subject:      "trusted-builder@example.com",
				IssuerRegExp: "^https://accounts\\.google\\.com$",
			},
		},
		{
			name: "regexp identity and exact issuer",
			opts: CertVerifyOptions{
				CertIdentityRegexp: ".*@example\\.com$",
				CertOidcIssuer:     "https://accounts.google.com",
			},
			want: cosign.Identity{
				SubjectRegExp: ".*@example\\.com$",
				Issuer:        "https://accounts.google.com",
			},
		},
		{
			name: "both exact and regexp issuer rejected",
			opts: CertVerifyOptions{
				CertIdentity:         "trusted-builder@example.com",
				CertOidcIssuer:       "https://token.actions.githubusercontent.com",
				CertOidcIssuerRegexp: ".*",
			},
			wantErrSubstr: "--certificate-oidc-issuer and --certificate-oidc-issuer-regexp",
		},
		{
			name: "both exact and regexp identity rejected",
			opts: CertVerifyOptions{
				CertIdentity:       "trusted-builder@example.com",
				CertIdentityRegexp: ".*",
				CertOidcIssuer:     "https://accounts.google.com",
			},
			wantErrSubstr: "--certificate-identity and --certificate-identity-regexp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.opts.Identities()
			if tt.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErrSubstr)
				}
				if !strings.Contains(err.Error(), tt.wantErrSubstr) {
					t.Fatalf("unexpected error: got %q, want substring %q", err.Error(), tt.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("Identities() = %+v, want [%+v]", got, tt.want)
			}
		})
	}
}
