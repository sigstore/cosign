// Copyright 2026 The Sigstore Authors.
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
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/cosign/v4/internal/ui"
	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	"github.com/sigstore/rekor/pkg/generated/client"
)

func TestSetTrustedMaterialNewBundleTUFError(t *testing.T) {
	setBrokenTrustedRootTUFEnv(t)

	co := &cosign.CheckOpts{}
	err := SetTrustedMaterial("", false, co)

	if err == nil {
		t.Fatal("expected trusted root TUF error")
	}
	if !strings.Contains(err.Error(), "getting trusted root from TUF for bundle verification") {
		t.Fatalf("expected bundle trusted root error, got %v", err)
	}
	if !strings.Contains(err.Error(), "error reading root.json given by TUF_ROOT_JSON") {
		t.Fatalf("expected underlying TUF error, got %v", err)
	}
	if co.TrustedMaterial != nil {
		t.Fatal("expected TrustedMaterial to remain unset")
	}
}

func setBrokenTrustedRootTUFEnv(t *testing.T) {
	t.Helper()
	t.Setenv(env.VariableTUFRootDir.String(), t.TempDir())
	t.Setenv(env.VariableTUFMirror.String(), "https://example.com/tuf")
	t.Setenv(env.VariableTUFRootJSON.String(), filepath.Join(t.TempDir(), "missing-root.json"))
	t.Setenv(env.VariableSigstoreCTLogPublicKeyFile.String(), "")
	t.Setenv(env.VariableSigstoreRootFile.String(), "")
	t.Setenv(env.VariableSigstoreRekorPublicKey.String(), "")
	t.Setenv(env.VariableSigstoreTSACertificateFile.String(), "")
}

func TestVerifyOfflineWithKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keyRef string
		sk     bool
		co     cosign.CheckOpts
		want   bool
	}{
		{name: "key, tlog ignored", keyRef: "cosign.pub", co: cosign.CheckOpts{IgnoreTlog: true}, want: true},
		{name: "security key, tlog ignored", sk: true, co: cosign.CheckOpts{IgnoreTlog: true}, want: true},
		{name: "no key", co: cosign.CheckOpts{IgnoreTlog: true}},
		{name: "tlog required", keyRef: "cosign.pub", co: cosign.CheckOpts{}},
		{name: "signed timestamps", keyRef: "cosign.pub", co: cosign.CheckOpts{IgnoreTlog: true, UseSignedTimestamps: true}},
		{name: "timestamp threshold without UseSignedTimestamps", keyRef: "cosign.pub", co: cosign.CheckOpts{IgnoreTlog: true, TimestampThreshold: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := verifyOfflineWithKey(tc.keyRef, tc.sk, &tc.co); got != tc.want {
				t.Errorf("verifyOfflineWithKey() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPrintVerificationHeader(t *testing.T) {
	const (
		offlineTlogLine  = "Existence of the claims in the transparency log was verified offline"
		onlineTlogLine   = "The claims were present in the transparency log"
		tlogValidityLine = "The signatures were integrated into the transparency log when the certificate was valid"
		fulcioLine       = "The code-signing certificate was verified using trusted certificate authority certificates"
	)

	tests := []struct {
		name           string
		co             cosign.CheckOpts
		bundleVerified bool
		fulcioVerified bool
		wantContains   []string
		wantAbsent     []string
	}{
		{
			name:           "bundle verified with IgnoreTlog omits offline tlog claim",
			co:             cosign.CheckOpts{IgnoreTlog: true},
			bundleVerified: true,
			wantAbsent:     []string{offlineTlogLine, onlineTlogLine, tlogValidityLine},
		},
		{
			name:           "bundle verified without IgnoreTlog prints offline tlog claim",
			co:             cosign.CheckOpts{IgnoreTlog: false},
			bundleVerified: true,
			wantContains:   []string{offlineTlogLine},
			wantAbsent:     []string{onlineTlogLine, tlogValidityLine},
		},
		{
			name:           "rekor client with IgnoreTlog omits online tlog claims",
			co:             cosign.CheckOpts{IgnoreTlog: true, RekorClient: &client.Rekor{}},
			bundleVerified: false,
			wantAbsent:     []string{offlineTlogLine, onlineTlogLine, tlogValidityLine},
		},
		{
			name:           "rekor client without IgnoreTlog prints online tlog claims",
			co:             cosign.CheckOpts{IgnoreTlog: false, RekorClient: &client.Rekor{}},
			bundleVerified: false,
			wantContains:   []string{onlineTlogLine, tlogValidityLine},
			wantAbsent:     []string{offlineTlogLine},
		},
		{
			name:           "bundle not verified and no rekor client omits tlog claims",
			co:             cosign.CheckOpts{IgnoreTlog: false},
			bundleVerified: false,
			wantAbsent:     []string{offlineTlogLine, onlineTlogLine, tlogValidityLine},
		},
		{
			name:           "IgnoreTlog preserves other verification claims",
			co:             cosign.CheckOpts{IgnoreTlog: true},
			bundleVerified: true,
			fulcioVerified: true,
			wantContains:   []string{fulcioLine},
			wantAbsent:     []string{offlineTlogLine, onlineTlogLine},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := ui.RunWithTestCtx(func(ctx context.Context, _ ui.WriteFunc) {
				PrintVerificationHeader(ctx, "example.com/repo:latest", &tc.co, tc.bundleVerified, tc.fulcioVerified)
			})
			for _, want := range tc.wantContains {
				if !strings.Contains(out, want) {
					t.Errorf("expected output to contain %q, got:\n%s", want, out)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(out, absent) {
					t.Errorf("expected output NOT to contain %q, got:\n%s", absent, out)
				}
			}
		})
	}
}
