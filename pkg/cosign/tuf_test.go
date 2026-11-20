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

package cosign

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestTrustedRootWithContextStopsRefresh(t *testing.T) {
	t.Setenv("TUF_ROOT", t.TempDir())
	refreshRunning := func() bool {
		buf := make([]byte, 1<<20)
		return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "root.NewLiveTrustedRootFromTargetWithPeriod.func")
	}
	ctx, cancel := context.WithCancel(context.Background())

	trustedRoot, err := TrustedRootWithContext(ctx)
	require.NoError(t, err)
	require.NotNil(t, trustedRoot)
	require.True(t, refreshRunning())

	cancel()
	assert.Eventually(t, func() bool { return !refreshRunning() }, 5*time.Second, 10*time.Millisecond)
}

func TestStagingPQCRootAndTUFOpts(t *testing.T) {
	rootBytes := tuf.StagingPQCRoot()
	require.NotEmpty(t, rootBytes)

	// Cryptographically verify embedded PQC staging root with go-tuf/v2.
	rootMeta, err := metadata.Root().FromBytes(rootBytes)
	require.NoError(t, err)
	require.NoError(t, rootMeta.VerifyDelegate(metadata.ROOT, rootMeta))
	require.NotEmpty(t, rootMeta.Signed.Keys)
	for _, k := range rootMeta.Signed.Keys {
		assert.Equal(t, "ml-dsa", k.Type)
	}

	// Verify StagingPQCRoot returns a defensive copy.
	rootBytes[0] = 'X'
	assert.Equal(t, byte('{'), tuf.StagingPQCRoot()[0])

	t.Run("fallback to embedded root via TUF_PQC_MIRROR", func(t *testing.T) {
		t.Setenv("TUF_ROOT", t.TempDir())
		t.Setenv("TUF_PQC_MIRROR", tuf.StagingPQCMirror)
		t.Setenv("TUF_PQC_ROOT_JSON", "")
		opts, err := setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, tuf.StagingPQCMirror, opts.RepositoryBaseURL)
		assert.Equal(t, tuf.StagingPQCRoot(), opts.Root)
	})

	t.Run("trailing slash on StagingPQCMirror normalizes URL and uses embedded root", func(t *testing.T) {
		t.Setenv("TUF_ROOT", t.TempDir())
		t.Setenv("TUF_PQC_MIRROR", tuf.StagingPQCMirror+"/")
		t.Setenv("TUF_PQC_ROOT_JSON", "")
		opts, err := setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, tuf.StagingPQCMirror, opts.RepositoryBaseURL)
		assert.Equal(t, tuf.StagingPQCRoot(), opts.Root)
	})

	t.Run("PQC staging mirror is not trusted with the classical embedded roots", func(t *testing.T) {
		t.Setenv("TUF_ROOT", t.TempDir())
		t.Setenv("TUF_MIRROR", tuf.StagingPQCMirror)
		t.Setenv("TUF_ROOT_JSON", "")
		_, err := setTUFOpts()
		assert.ErrorContains(t, err, "could not find cached root.json")
	})

	t.Run("remote.json resolves pqc_mirror and cached root takes precedence over embedded", func(t *testing.T) {
		tufDir := t.TempDir()
		t.Setenv("TUF_ROOT", tufDir)
		t.Setenv("TUF_PQC_MIRROR", "")
		t.Setenv("TUF_PQC_ROOT_JSON", "")

		remoteBytes, err := json.Marshal(map[string]string{"mirror": "", "pqc_mirror": tuf.StagingPQCMirror})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), remoteBytes, 0o600))

		cachedDir := filepath.Join(tufDir, tuf.URLToPath(tuf.StagingPQCMirror))
		require.NoError(t, os.MkdirAll(cachedDir, 0o700))
		cachedRoot := []byte(`{"cached":true}`)
		require.NoError(t, os.WriteFile(filepath.Join(cachedDir, "root.json"), cachedRoot, 0o600))

		opts, err := setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, tuf.StagingPQCMirror, opts.RepositoryBaseURL)
		assert.Equal(t, cachedRoot, opts.Root)

		// Trailing slash in TUF_PQC_MIRROR must hit the exact same cached root.
		t.Setenv("TUF_PQC_MIRROR", tuf.StagingPQCMirror+"/")
		opts, err = setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, tuf.StagingPQCMirror, opts.RepositoryBaseURL)
		assert.Equal(t, cachedRoot, opts.Root)
		t.Setenv("TUF_PQC_MIRROR", "")

		// TUF_PQC_ROOT_JSON overrides cached root; TUF_ROOT_JSON does not apply to PQC.
		overridePath := filepath.Join(t.TempDir(), "override.json")
		overrideRoot := []byte(`{"override":true}`)
		require.NoError(t, os.WriteFile(overridePath, overrideRoot, 0o600))
		t.Setenv("TUF_ROOT_JSON", overridePath)
		opts, err = setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, cachedRoot, opts.Root)
		t.Setenv("TUF_ROOT_JSON", "")
		t.Setenv("TUF_PQC_ROOT_JSON", overridePath)
		opts, err = setTUFOptsForRepo(PQCTUFRepo)
		require.NoError(t, err)
		assert.Equal(t, overrideRoot, opts.Root)

		// The classical repository is explicitly not configured.
		_, err = setTUFOpts()
		assert.ErrorIs(t, err, ErrTUFRepoNotConfigured)
	})

	t.Run("unknown custom mirror without cached root fails closed", func(t *testing.T) {
		t.Setenv("TUF_ROOT", t.TempDir())
		t.Setenv("TUF_PQC_MIRROR", "https://tuf.example.invalid")
		t.Setenv("TUF_PQC_ROOT_JSON", "")
		_, err := setTUFOptsForRepo(PQCTUFRepo)
		assert.ErrorContains(t, err, "could not find cached root.json")
	})
}

func TestConfiguredMirror(t *testing.T) {
	tests := []struct {
		name          string
		remote        string
		wantClassical string
		wantPQC       string
	}{
		{
			name:          "initialize never run uses the public repositories",
			wantClassical: tuf.DefaultMirror,
			wantPQC:       "",
		},
		{
			name:          "legacy prod remote.json",
			remote:        `{"mirror":"https://tuf-repo-cdn.sigstore.dev"}`,
			wantClassical: tuf.DefaultMirror,
			wantPQC:       "",
		},
		{
			name:          "legacy staging remote.json does not configure PQC",
			remote:        `{"mirror":"https://tuf-repo-cdn.sigstage.dev/"}`,
			wantClassical: tuf.StagingMirror,
			wantPQC:       "",
		},
		{
			name:          "staging remote.json with both mirrors",
			remote:        `{"mirror":"https://tuf-repo-cdn.sigstage.dev","pqc_mirror":"https://tuf.v2.sigstage.dev"}`,
			wantClassical: tuf.StagingMirror,
			wantPQC:       tuf.StagingPQCMirror,
		},
		{
			name:          "legacy custom remote.json is classical only",
			remote:        `{"mirror":"https://tuf.example.com"}`,
			wantClassical: "https://tuf.example.com",
			wantPQC:       "",
		},
		{
			name:          "explicitly disabled PQC repository",
			remote:        `{"mirror":"https://tuf-repo-cdn.sigstage.dev","pqc_mirror":""}`,
			wantClassical: tuf.StagingMirror,
			wantPQC:       "",
		},
		{
			name:          "PQC only",
			remote:        `{"mirror":"","pqc_mirror":"https://pqc.example.com"}`,
			wantClassical: "",
			wantPQC:       "https://pqc.example.com",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tufDir := t.TempDir()
			if tc.remote != "" {
				require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(tc.remote), 0o600))
			}
			t.Setenv("TUF_MIRROR", "")
			t.Setenv("TUF_PQC_MIRROR", "")
			got, err := configuredMirror(ClassicalTUFRepo, tufDir)
			require.NoError(t, err)
			assert.Equal(t, tc.wantClassical, got)
			got, err = configuredMirror(PQCTUFRepo, tufDir)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPQC, got)
		})
	}

	t.Run("missing pqc_mirror resolves to the production PQC mirror once it exists", func(t *testing.T) {
		origMirror := defaultPQCMirror
		defaultPQCMirror = "https://pqc.sigstore.example"
		t.Cleanup(func() { defaultPQCMirror = origMirror })
		tufDir := t.TempDir()
		got, err := configuredMirror(PQCTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, defaultPQCMirror, got)
		require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(`{"mirror":"https://tuf-repo-cdn.sigstore.dev"}`), 0o600))
		got, err = configuredMirror(PQCTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, defaultPQCMirror, got)

		// An explicitly disabled PQC repository stays disabled.
		require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(`{"mirror":"https://tuf-repo-cdn.sigstore.dev","pqc_mirror":""}`), 0o600))
		got, err = configuredMirror(PQCTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, "", got)

		// A custom classical repository without pqc_mirror does not pick up the production PQC repository.
		require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(`{"mirror":"https://tuf.example.com"}`), 0o600))
		got, err = configuredMirror(PQCTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})

	t.Run("environment overrides remote.json", func(t *testing.T) {
		tufDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tufDir, "remote.json"), []byte(`{"mirror":"","pqc_mirror":""}`), 0o600))
		t.Setenv("TUF_MIRROR", "https://classical.example.com/")
		t.Setenv("TUF_PQC_MIRROR", "https://pqc.example.com/")
		got, err := configuredMirror(ClassicalTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, "https://classical.example.com", got)
		got, err = configuredMirror(PQCTUFRepo, tufDir)
		require.NoError(t, err)
		assert.Equal(t, "https://pqc.example.com", got)
	})
}

func TestVerifyTrustedMaterialPublicKeyVerifiers(t *testing.T) {
	empty := &verifyTrustedMaterial{}
	assert.Nil(t, empty.PublicKeyVerifiers())
	_, err := empty.PublicKeyVerifier("hint")
	assert.Error(t, err)

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	v, err := signature.LoadDefaultVerifier(priv.Public())
	require.NoError(t, err)
	ek := root.NewExpiringKey(v, time.Time{}, time.Time{})
	tm := &verifyTrustedMaterial{
		keyTrustedMaterial: root.NewTrustedPublicKeyVerifiers(ek),
	}
	verifiers := tm.PublicKeyVerifiers()
	require.Len(t, verifiers, 1)
	assert.Equal(t, ek, verifiers[0])
}
