// Copyright 2025 The Sigstore Authors.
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
package initialize

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func newKey() (*metadata.Key, signature.Signer, error) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	public, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	signer, err := signature.LoadSigner(private, crypto.Hash(0))
	if err != nil {
		return nil, nil, err
	}
	return public, signer, nil
}

func newMLDSAKey() (*metadata.Key, signature.Signer, error) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, nil, err
	}
	public, err := metadata.KeyFromPublicKey(private.Public())
	if err != nil {
		return nil, nil, err
	}
	signer, err := signature.LoadSigner(private, crypto.Hash(0))
	if err != nil {
		return nil, nil, err
	}
	return public, signer, nil
}

func newTUF(td string, targetList map[string][]byte) error {
	return newTUFWithKeyGen(td, targetList, newKey)
}

func newTUFWithKeyGen(td string, targetList map[string][]byte, keyGen func() (*metadata.Key, signature.Signer, error)) error {
	expiration := time.Now().AddDate(0, 0, 1).UTC()
	targets := metadata.Targets(expiration)
	targetsDir := filepath.Join(td, "targets")
	err := os.Mkdir(targetsDir, 0700)
	if err != nil {
		return err
	}
	for name, content := range targetList {
		targetPath := filepath.Join(targetsDir, name)
		err := os.WriteFile(targetPath, content, 0600)
		if err != nil {
			return err
		}
		targetFileInfo, err := metadata.TargetFile().FromFile(targetPath, "sha256")
		if err != nil {
			return err
		}
		targets.Signed.Targets[name] = targetFileInfo
	}
	snapshot := metadata.Snapshot(expiration)
	timestamp := metadata.Timestamp(expiration)
	root := metadata.Root(expiration)
	root.Signed.ConsistentSnapshot = false
	public, signer, err := keyGen()
	if err != nil {
		return err
	}
	for _, name := range []string{"targets", "snapshot", "timestamp", "root"} {
		err := root.Signed.AddKey(public, name)
		if err != nil {
			return err
		}
		switch name {
		case "targets":
			_, err = targets.Sign(signer)
		case "snapshot":
			_, err = snapshot.Sign(signer)
		case "timestamp":
			_, err = timestamp.Sign(signer)
		case "root":
			_, err = root.Sign(signer)
		}
		if err != nil {
			return err
		}
	}
	err = targets.ToFile(filepath.Join(td, "targets.json"), false)
	if err != nil {
		return err
	}
	err = snapshot.ToFile(filepath.Join(td, "snapshot.json"), false)
	if err != nil {
		return err
	}
	err = timestamp.ToFile(filepath.Join(td, "timestamp.json"), false)
	if err != nil {
		return err
	}
	err = root.ToFile(filepath.Join(td, "1.root.json"), false)
	if err != nil {
		return err
	}
	err = root.VerifyDelegate("root", root)
	if err != nil {
		return err
	}
	err = root.VerifyDelegate("targets", targets)
	if err != nil {
		return err
	}
	err = root.VerifyDelegate("snapshot", snapshot)
	if err != nil {
		return err
	}
	err = root.VerifyDelegate("timestamp", timestamp)
	return err
}

func captureOutput(f func() error) (string, string, error) {
	stdout := os.Stdout
	stderr := os.Stderr
	rout, wout, _ := os.Pipe()
	os.Stdout = wout
	rerr, werr, _ := os.Pipe()
	os.Stderr = werr
	err := f()
	os.Stdout = stdout
	os.Stderr = stderr
	wout.Close()
	werr.Close()
	out, _ := io.ReadAll(rout)
	errMsg, _ := io.ReadAll(rerr)
	return string(out), string(errMsg), err
}

func mirrorCacheDir(cache, mirror string) string {
	return filepath.Join(cache, tuf.URLToPath(cosign.NormalizeMirror(mirror)))
}

func readRemote(t *testing.T, cache string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cache, "remote.json"))
	require.NoError(t, err)
	remote := map[string]string{}
	require.NoError(t, json.Unmarshal(b, &remote))
	return remote
}

type testRepo struct {
	url      string
	rootPath string
}

func newTestRepo(t *testing.T, targets map[string][]byte, keyGen func() (*metadata.Key, signature.Signer, error)) testRepo {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, newTUFWithKeyGen(dir, targets, keyGen))
	server := httptest.NewServer(http.FileServer(http.Dir(dir)))
	t.Cleanup(server.Close)
	return testRepo{url: server.URL, rootPath: filepath.Join(dir, "1.root.json")}
}

var (
	trustedRootTarget   = []byte(`{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`)
	signingConfigTarget = []byte(`{"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}`)
	fullTargets         = map[string][]byte{
		"trusted_root.json":        trustedRootTarget,
		"signing_config.v0.2.json": signingConfigTarget,
	}
)

func TestDoInitialize(t *testing.T) {
	tests := []struct {
		name       string
		targets    map[string][]byte
		root       string
		wantStdErr string
		wantErr    string
		// wantRootErr expects an error reading the root.json path.
		wantRootErr bool
		wantFiles   []string
	}{
		{
			name:      "tuf v2 with trusted root and signing config",
			targets:   fullTargets,
			root:      "1.root.json",
			wantFiles: []string{filepath.Join("targets", "trusted_root.json"), filepath.Join("targets", "signing_config.v0.2.json")},
		},
		{
			name: "no trusted root fails without TUF v1 fallback",
			targets: map[string][]byte{
				"ctfe.pub":                 []byte(`-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----`),
				"signing_config.v0.2.json": signingConfigTarget,
			},
			root:    "1.root.json",
			wantErr: "fetching trusted_root.json from classical TUF mirror",
		},
		{
			name: "missing signing config warns",
			targets: map[string][]byte{
				"trusted_root.json": trustedRootTarget,
			},
			root:       "1.root.json",
			wantStdErr: "Could not fetch signing_config.json from the TUF mirror",
		},
		{
			// The root path is the repository directory itself, so reading it
			// fails (the error text is OS-specific, but names the path).
			name:        "invalid root - should not try to use embedded",
			wantRootErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tufRepo := t.TempDir()
			err := newTUF(tufRepo, test.targets)
			if err != nil {
				t.Fatal(err)
			}
			tufServer := httptest.NewServer(http.FileServer(http.Dir(tufRepo)))
			t.Cleanup(tufServer.Close)
			rootJSONPath := filepath.Join(tufRepo, test.root)
			tufCache := t.TempDir()
			t.Setenv("TUF_ROOT", tufCache)
			gotStdOut, gotStdErr, gotErr := captureOutput(func() error {
				return DoInitialize(context.Background(), rootJSONPath, tufServer.URL)
			})
			if test.wantRootErr {
				test.wantErr = rootJSONPath
			}
			if test.wantErr != "" {
				assert.ErrorContains(t, gotErr, test.wantErr)
				assert.NoFileExists(t, filepath.Join(tufCache, "remote.json"))
				return
			}
			assert.NoError(t, gotErr)
			assert.Empty(t, gotStdOut)
			if test.wantStdErr == "" {
				assert.Empty(t, gotStdErr)
			} else {
				assert.Contains(t, gotStdErr, test.wantStdErr)
			}
			for _, f := range test.wantFiles {
				assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, tufServer.URL), f))
			}
			assert.Equal(t, map[string]string{"mirror": tufServer.URL, "pqc_mirror": ""}, readRemote(t, tufCache))
			if _, ok := test.targets["signing_config.v0.2.json"]; ok {
				sc, err := cosign.SigningConfig()
				assert.NoError(t, err)
				assert.NotNil(t, sc)
			}
			ok, err := cosign.HasPQCRepo()
			assert.NoError(t, err)
			assert.False(t, ok)
		})
	}
}

// TestDoInitializeFileMirror covers a file:// mirror (a local filestore
// remote for air-gapped use), which is served without an HTTP server.
func TestDoInitializeFileMirror(t *testing.T) {
	tufRepo := t.TempDir()
	require.NoError(t, newTUF(tufRepo, fullTargets))
	repoPath := filepath.ToSlash(tufRepo)
	if !strings.HasPrefix(repoPath, "/") {
		// Windows paths such as C:/repo become file:///C:/repo.
		repoPath = "/" + repoPath
	}
	mirror := "file://" + repoPath
	tufCache := t.TempDir()
	t.Setenv("TUF_ROOT", tufCache)

	require.NoError(t, DoInitialize(context.Background(), filepath.Join(tufRepo, "1.root.json"), mirror))
	assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, mirror), "targets", "trusted_root.json"))
	assert.Equal(t, map[string]string{"mirror": mirror, "pqc_mirror": ""}, readRemote(t, tufCache))

	// Later commands read the same file:// mirror.
	sc, err := cosign.SigningConfig()
	require.NoError(t, err)
	assert.NotNil(t, sc)
}

func TestDoInitializeRepos(t *testing.T) {
	classical := newTestRepo(t, fullTargets, newKey)
	pqc := newTestRepo(t, fullTargets, newMLDSAKey)
	classicalSpec := &RepoSpec{Mirror: classical.url, Root: classical.rootPath}
	pqcSpec := &RepoSpec{Mirror: pqc.url + "/", Root: pqc.rootPath}

	t.Run("classical and PQC", func(t *testing.T) {
		tufCache := t.TempDir()
		t.Setenv("TUF_ROOT", tufCache)
		require.NoError(t, DoInitializeRepos(context.Background(), classicalSpec, pqcSpec))

		assert.Equal(t, map[string]string{"mirror": classical.url, "pqc_mirror": pqc.url}, readRemote(t, tufCache))
		assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, classical.url), "targets", "trusted_root.json"))
		assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, pqc.url), "root.json"))
		assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, pqc.url), "targets", "trusted_root.json"))
		assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, pqc.url), "targets", "signing_config.v0.2.json"))

		_, err := cosign.TrustedRoot()
		assert.NoError(t, err)
		_, err = cosign.PQCTrustedRoot()
		assert.NoError(t, err)
		_, err = cosign.PQCSigningConfig()
		assert.NoError(t, err)

		// Re-running with only the classical repository removes the PQC
		// repository from the configuration but leaves the classical cache.
		require.NoError(t, DoInitializeRepos(context.Background(), classicalSpec, nil))
		assert.Equal(t, map[string]string{"mirror": classical.url, "pqc_mirror": ""}, readRemote(t, tufCache))
		ok, err := cosign.HasPQCRepo()
		assert.NoError(t, err)
		assert.False(t, ok)
		_, err = cosign.PQCTrustedRoot()
		assert.ErrorIs(t, err, cosign.ErrTUFRepoNotConfigured)
		assert.FileExists(t, filepath.Join(mirrorCacheDir(tufCache, classical.url), "targets", "trusted_root.json"))
	})

	t.Run("PQC only", func(t *testing.T) {
		tufCache := t.TempDir()
		t.Setenv("TUF_ROOT", tufCache)
		require.NoError(t, DoInitializeRepos(context.Background(), nil, pqcSpec))

		assert.Equal(t, map[string]string{"mirror": "", "pqc_mirror": pqc.url}, readRemote(t, tufCache))
		_, err := cosign.PQCTrustedRoot()
		assert.NoError(t, err)
		// The classical repository must not silently fall back to the public instance.
		_, err = cosign.TrustedRoot()
		assert.ErrorIs(t, err, cosign.ErrTUFRepoNotConfigured)
		_, err = cosign.SigningConfig()
		assert.ErrorIs(t, err, cosign.ErrTUFRepoNotConfigured)
	})

	priorRemote := []byte(`{"mirror":"https://tuf-repo-cdn.sigstore.dev"}`)
	failures := []struct {
		name      string
		classical *RepoSpec
		pqc       func(t *testing.T) *RepoSpec
		wantErr   string
	}{
		{
			name: "PQC repository without trusted root",
			pqc: func(t *testing.T) *RepoSpec {
				r := newTestRepo(t, map[string][]byte{"signing_config.v0.2.json": signingConfigTarget}, newMLDSAKey)
				return &RepoSpec{Mirror: r.url, Root: r.rootPath}
			},
			wantErr: "fetching trusted_root.json from PQC TUF mirror",
		},
		{
			name: "PQC repository without signing config",
			pqc: func(t *testing.T) *RepoSpec {
				r := newTestRepo(t, map[string][]byte{"trusted_root.json": trustedRootTarget}, newMLDSAKey)
				return &RepoSpec{Mirror: r.url, Root: r.rootPath}
			},
			wantErr: "fetching signing_config.json from PQC TUF mirror",
		},
		{
			name: "PQC repository without root for unknown mirror",
			pqc: func(_ *testing.T) *RepoSpec {
				return &RepoSpec{Mirror: pqc.url}
			},
			wantErr: "a root.json is required for PQC TUF mirror",
		},
		{
			name:      "mismatched ML-DSA root alongside a valid classical repository",
			classical: classicalSpec,
			pqc: func(t *testing.T) *RepoSpec {
				other := newTestRepo(t, fullTargets, newMLDSAKey)
				return &RepoSpec{Mirror: pqc.url, Root: other.rootPath}
			},
			wantErr: "from PQC TUF mirror",
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			// A failed initialization must leave the previous configuration untouched.
			tufCache := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(tufCache, "remote.json"), priorRemote, 0o600))
			t.Setenv("TUF_ROOT", tufCache)

			err := DoInitializeRepos(context.Background(), tc.classical, tc.pqc(t))
			assert.ErrorContains(t, err, tc.wantErr)
			gotRemote, err := os.ReadFile(filepath.Join(tufCache, "remote.json"))
			require.NoError(t, err)
			assert.Equal(t, priorRemote, gotRemote)
		})
	}

	t.Run("pending PQC leaves pqc_mirror out of remote.json", func(t *testing.T) {
		tufCache := t.TempDir()
		t.Setenv("TUF_ROOT", tufCache)
		require.NoError(t, doInitializeRepos(context.Background(), classicalSpec, nil, true))
		assert.Equal(t, map[string]string{"mirror": classical.url}, readRemote(t, tufCache))

		// An explicit classical-only run records PQC as disabled.
		require.NoError(t, DoInitializeRepos(context.Background(), classicalSpec, nil))
		assert.Equal(t, map[string]string{"mirror": classical.url, "pqc_mirror": ""}, readRemote(t, tufCache))
	})

	t.Run("no repositories", func(t *testing.T) {
		assert.Error(t, DoInitializeRepos(context.Background(), nil, nil))
	})
}

func TestDefaultAndStagingRepos(t *testing.T) {
	classical, pqc := DefaultRepos()
	assert.Equal(t, tuf.DefaultMirror, classical.Mirror)
	// There is no production PQC TUF repository yet.
	assert.Nil(t, pqc)

	assert.True(t, IsDefaultClassical(classical))
	assert.True(t, IsDefaultClassical(&RepoSpec{Mirror: tuf.DefaultMirror + "/"}))
	assert.False(t, IsDefaultClassical(&RepoSpec{Mirror: tuf.DefaultMirror, Root: "root.json"}))
	assert.False(t, IsDefaultClassical(&RepoSpec{Mirror: tuf.StagingMirror}))

	classical, pqc = StagingRepos()
	assert.Equal(t, tuf.StagingMirror, classical.Mirror)
	require.NotNil(t, pqc)
	assert.Equal(t, tuf.StagingPQCMirror, pqc.Mirror)
}
