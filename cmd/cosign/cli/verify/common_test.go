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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	"github.com/sigstore/sigstore-go/pkg/root"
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

func TestSetTrustedMaterialPQCRepo(t *testing.T) {
	t.Run("PQC-only configuration does not load the classical trusted root", func(t *testing.T) {
		tufDir := t.TempDir()
		t.Setenv(env.VariableTUFRootDir.String(), tufDir)
		t.Setenv(env.VariableTUFMirror.String(), "")
		t.Setenv(env.VariableTUFPQCMirror.String(), "")
		t.Setenv(env.VariableTUFPQCRootJSON.String(), filepath.Join(t.TempDir(), "missing-root.json"))
		if err := os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(`{"mirror":"","pqc_mirror":"https://pqc.example.com"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		co := &cosign.CheckOpts{}
		err := SetTrustedMaterial("", false, co)
		if err == nil || !strings.Contains(err.Error(), "getting PQC trusted root from TUF") {
			t.Fatalf("expected PQC trusted root error, got %v", err)
		}
		if !strings.Contains(err.Error(), "TUF_PQC_ROOT_JSON") {
			t.Fatalf("expected underlying PQC TUF error, got %v", err)
		}
		if co.TrustedMaterial != nil {
			t.Fatal("expected classical TrustedMaterial to remain unset")
		}
	})

	t.Run("trusted root file is used for both v1 and v2 bundles", func(t *testing.T) {
		setBrokenTrustedRootTUFEnv(t)
		co := &cosign.CheckOpts{}
		err := SetTrustedMaterial("/nonexistent/trusted_root.json", false, co)
		if err == nil || !strings.Contains(err.Error(), "loading trusted root") {
			t.Fatalf("expected trusted root file error, got %v", err)
		}
		if co.PQCTrustedMaterial != nil {
			t.Fatal("expected PQCTrustedMaterial to remain unset")
		}
	})
}

func TestSetPQCTrustedMaterialFailureOnlyAffectsV2(t *testing.T) {
	loader := func(tm root.TrustedMaterial, err error) func() (root.TrustedMaterial, error) {
		return func() (root.TrustedMaterial, error) { return tm, err }
	}
	loadErr := errors.New("PQC TUF repository unavailable")
	failingLoad := loader(nil, loadErr)

	t.Run("classical trusted root available", func(t *testing.T) {
		co := &cosign.CheckOpts{TrustedMaterial: &root.TrustedRoot{}}
		if err := setPQCTrustedMaterial(co, failingLoad); err != nil {
			t.Fatalf("expected no error so classical bundles still verify, got %v", err)
		}
		if co.PQCTrustedMaterial != nil {
			t.Fatal("expected PQCTrustedMaterial to remain unset")
		}
		if !errors.Is(co.PQCTrustedMaterialErr, loadErr) {
			t.Fatalf("expected recorded PQC load error, got %v", co.PQCTrustedMaterialErr)
		}
	})

	t.Run("no classical trusted root", func(t *testing.T) {
		co := &cosign.CheckOpts{}
		err := setPQCTrustedMaterial(co, failingLoad)
		if !errors.Is(err, loadErr) {
			t.Fatalf("expected PQC load error, got %v", err)
		}
	})

	t.Run("success", func(t *testing.T) {
		tm := &root.TrustedRoot{}
		co := &cosign.CheckOpts{}
		if err := setPQCTrustedMaterial(co, loader(tm, nil)); err != nil {
			t.Fatal(err)
		}
		if co.PQCTrustedMaterial != tm || co.PQCTrustedMaterialErr != nil {
			t.Fatal("expected PQCTrustedMaterial to be set")
		}
	})
}

func TestSetTrustedMaterialFileServesV1AndV2(t *testing.T) {
	trPath := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(trPath, []byte(`{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	co := &cosign.CheckOpts{}
	if err := SetTrustedMaterial(trPath, false, co); err != nil {
		t.Fatal(err)
	}
	if co.TrustedMaterial == nil || co.PQCTrustedMaterial != co.TrustedMaterial {
		t.Fatal("expected the trusted root file to be used for both v1 and v2 bundles")
	}
	if co.PQCTrustedMaterialErr != nil {
		t.Fatalf("unexpected PQC trusted root error: %v", co.PQCTrustedMaterialErr)
	}
}
