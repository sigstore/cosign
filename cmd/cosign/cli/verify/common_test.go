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
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/cosign/env"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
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

func TestLoadBundleFromPath(t *testing.T) {
	td := t.TempDir()
	digest := sha256.Sum256([]byte("foo"))
	legacyPath := writeLegacyBundleFile(t, td)
	sigOnlyPath := writeBlobFile(t, td, `{"base64Signature":"MEUCIQ=="}`, "sig-only.json")
	v03, err := os.ReadFile(makeLocalNewBundle(t, []byte("sig"), digest))
	if err != nil {
		t.Fatal(err)
	}
	v02Path := writeBlobFile(t, td, strings.Replace(string(v03), "bundle.v0.3+json", "bundle.v0.2+json", 1), "v02.sigstore.json")

	tests := []struct {
		name        string
		path        string
		expectedErr string
		opts        []sgbundle.Option
		legacy      bool
		notExist    bool
	}{
		{
			name: "sigstore bundle",
			path: makeLocalNewBundle(t, []byte("sig"), digest),
		},
		{
			name: "legacy cosign bundle",
			path: legacyPath,
			// protojson varies the spacing in its messages on purpose, so
			// only the text this package writes is matched exactly.
			expectedErr: legacyPath + " is a legacy cosign bundle; cosign v4 verifies only Sigstore bundles (legacy bundles were last supported in cosign v3): ",
			legacy:      true,
		},
		{
			name:        "legacy keys with an empty signature keep the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":"","cert":"LS0tLS1CRUdJTg=="}`, "empty-sig.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name: "bundle options are applied: v0.2 bundle loads without them",
			path: v02Path,
		},
		{
			name:        "bundle options are applied: v0.2 bundle fails with a certificate chain allowed",
			path:        v02Path,
			opts:        []sgbundle.Option{sgbundle.AllowCertificateChain()},
			expectedErr: "certificate chain verification is only supported",
		},
		{
			name:        "Sigstore bundle with a stray base64Signature keeps the parsing error",
			path:        writeBlobFile(t, td, `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","base64Signature":"MEUCIQ=="}`, "mixed.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name:        "legacy keys with an extra field keep the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":"MEUCIQ==","cert":"LS0tLS1CRUdJTg==","extra":true}`, "extra.json"),
			expectedErr: "unknown field",
		},
		{
			name:        "non-string base64Signature keeps the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":1}`, "number-sig.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name:        "legacy keys with a non-string cert keep the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":"MEUCIQ==","cert":5}`, "number-cert.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name:        "legacy keys with a non-object rekorBundle keep the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":"MEUCIQ==","rekorBundle":"x"}`, "string-rekor.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name:        "legacy keys with a malformed rekorBundle keep the parsing error",
			path:        writeBlobFile(t, td, `{"base64Signature":"MEUCIQ==","rekorBundle":{"Payload":{"logIndex":"one"}}}`, "bad-rekor.json"),
			expectedErr: `unknown field "base64Signature"`,
		},
		{
			name:        "legacy bundle with only a signature gets the legacy message",
			path:        sigOnlyPath,
			expectedErr: sigOnlyPath + " is a legacy cosign bundle; ",
			legacy:      true,
		},
		{
			name: "JSON array keeps the parsing error",
			path: writeBlobFile(t, td, "[]", "array.json"),
		},
		{
			name: "sigstore bundle that fails validation keeps its error",
			path: writeBlobFile(t, td, `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`, "invalid.sigstore.json"),
		},
		{
			name:        "other unknown field keeps the parsing error",
			path:        writeBlobFile(t, td, `{"foo":"bar"}`, "other.json"),
			expectedErr: `unknown field "foo"`,
		},
		{
			name: "JSON null keeps the parsing error",
			path: writeBlobFile(t, td, "null", "null.json"),
		},
		{
			name: "empty file keeps the parsing error",
			path: writeBlobFile(t, td, "", "empty.json"),
		},
		{
			name:        "not JSON keeps the parsing error",
			path:        writeBlobFile(t, td, "not json", "not.json"),
			expectedErr: "proto",
		},
		{
			name:     "missing file keeps the read error",
			path:     filepath.Join(td, "missing.json"),
			notExist: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, loadErr := sgbundle.LoadJSONFromPath(tt.path, tt.opts...)
			got, err := loadBundleFromPath(tt.path, tt.opts...)
			if loadErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got == nil || b == nil {
					t.Fatal("expected a bundle")
				}
				return
			}
			if err == nil {
				t.Fatalf("expected an error, sigstore-go returned %v", loadErr)
			}
			if got != nil {
				t.Fatal("expected no bundle with an error")
			}
			if tt.expectedErr != "" && !strings.Contains(err.Error(), tt.expectedErr) {
				t.Fatalf("expected error containing %q, got: %v", tt.expectedErr, err)
			}
			if tt.notExist && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected a not-exist error, got: %v", err)
			}
			if tt.legacy {
				if !strings.HasPrefix(err.Error(), tt.expectedErr) {
					t.Fatalf("expected error starting with %q, got: %v", tt.expectedErr, err)
				}
				if !strings.HasSuffix(err.Error(), loadErr.Error()) || errors.Unwrap(err) == nil {
					t.Fatalf("expected the parsing error %q to be wrapped, got: %v", loadErr, err)
				}
				return
			}
			// Anything that is not a legacy bundle must come back unchanged.
			if err.Error() != loadErr.Error() {
				t.Fatalf("expected the original error %q, got %q", loadErr, err)
			}
			if strings.Contains(err.Error(), "legacy cosign bundle") {
				t.Fatalf("unexpected legacy bundle message: %v", err)
			}
		})
	}
}

// writeLegacyBundleFile writes a bundle in the legacy cosign format, as
// written by `cosign sign-blob --bundle` before the Sigstore bundle format.
func writeLegacyBundleFile(t *testing.T, td string) string {
	t.Helper()
	path := filepath.Join(td, "legacy.bundle.json")
	contents := `{"base64Signature":"MEUCIQ==","cert":"LS0tLS1CRUdJTg==",` +
		`"rekorBundle":{"SignedEntryTimestamp":"MEUCIQ==","Payload":{"body":"e30=","integratedTime":1,"logIndex":1,"logID":"00"}}}`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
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
