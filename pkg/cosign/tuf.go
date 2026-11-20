// Copyright 2025 The Sigstore Authors.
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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sigstore/cosign/v4/internal/useragent"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

// ErrTUFRepoNotConfigured is returned when the requested TUF repository
// (classical or PQC) has not been configured by `cosign initialize`.
var ErrTUFRepoNotConfigured = errors.New("TUF repository not configured")

// TUFRepo identifies one of the TUF repositories cosign can be initialized with.
type TUFRepo int

const (
	// ClassicalTUFRepo is the TUF repository distributing classical (non-PQC) trust material.
	ClassicalTUFRepo TUFRepo = iota
	// PQCTUFRepo is the TUF repository distributing post-quantum (ML-DSA) trust material.
	PQCTUFRepo
)

func (r TUFRepo) String() string {
	if r == PQCTUFRepo {
		return "PQC"
	}
	return "classical"
}

const (
	// RemoteFileName is the name of the file in the TUF cache directory that
	// records the configured TUF mirrors.
	RemoteFileName = "remote.json"
	// RemoteMirrorKey is the remote.json key for the classical TUF mirror.
	RemoteMirrorKey = "mirror"
	// RemotePQCMirrorKey is the remote.json key for the PQC TUF mirror.
	RemotePQCMirrorKey = "pqc_mirror"
)

// defaultPQCMirror is the production public-good PQC TUF mirror. It is empty
// until the production PQC TUF repository exists; until then no default PQC
// repository is configured.
var (
	defaultPQCMirror = ""
	defaultPQCRoot   = func() []byte { return nil }
)

// NormalizeMirror trims trailing slashes so mirror URLs compare consistently.
func NormalizeMirror(mirror string) string {
	return strings.TrimRight(mirror, "/")
}

// DefaultPQCMirror returns the production public-good PQC TUF mirror, or ""
// while no production PQC TUF repository exists.
func DefaultPQCMirror() string {
	return NormalizeMirror(defaultPQCMirror)
}

// EmbeddedRoot returns the embedded root.json for a known public mirror of
// the given repository, or nil if the mirror is not a known public mirror.
func EmbeddedRoot(repo TUFRepo, mirror string) []byte {
	mirror = NormalizeMirror(mirror)
	if mirror == "" {
		return nil
	}
	switch repo {
	case ClassicalTUFRepo:
		switch mirror {
		case NormalizeMirror(tuf.DefaultMirror):
			return tuf.DefaultRoot()
		case NormalizeMirror(tuf.StagingMirror):
			return tuf.StagingRoot()
		}
	case PQCTUFRepo:
		switch mirror {
		case NormalizeMirror(tuf.StagingPQCMirror):
			return tuf.StagingPQCRoot()
		case NormalizeMirror(defaultPQCMirror):
			return defaultPQCRoot()
		}
	}
	return nil
}

// RemoteConfig is the content of remote.json. A nil field means the key is
// absent; an empty string means the repository is explicitly not configured.
type RemoteConfig struct {
	Mirror    *string
	PQCMirror *string
}

// ReadRemoteConfig reads remote.json from the TUF cache directory. It returns
// nil and no error if `cosign initialize` has never been run.
func ReadRemoteConfig(cachePath string) (*RemoteConfig, error) {
	remoteBytes, err := os.ReadFile(filepath.Join(cachePath, RemoteFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("error reading %s: %w", RemoteFileName, err)
	}
	remote := make(map[string]string)
	if err := json.Unmarshal(remoteBytes, &remote); err != nil {
		return nil, fmt.Errorf("error unmarshalling %s: %w", RemoteFileName, err)
	}
	rc := &RemoteConfig{}
	if v, ok := remote[RemoteMirrorKey]; ok {
		rc.Mirror = &v
	}
	if v, ok := remote[RemotePQCMirrorKey]; ok {
		rc.PQCMirror = &v
	}
	return rc, nil
}

// configuredMirror returns the mirror configured for repo, or "" if the
// repository is not configured. Environment variables take precedence over
// remote.json, which is the source of truth for which repositories have been
// initialized:
//   - "mirror"/"pqc_mirror" set to a URL: that repository is configured.
//   - set to "": the repository was explicitly not configured.
//   - "pqc_mirror" absent: PQC has not been initialized yet. If the classical
//     repository is the production public-good repository (or remote.json does
//     not exist, i.e. `cosign initialize` was never run), the production PQC
//     repository is used once it exists and is initialized on first use.
func configuredMirror(repo TUFRepo, cachePath string) (string, error) {
	envVar := env.VariableTUFMirror
	if repo == PQCTUFRepo {
		envVar = env.VariableTUFPQCMirror
	}
	if mirror := env.Getenv(envVar); mirror != "" { //nolint:forbidigo
		return NormalizeMirror(mirror), nil
	}
	rc, err := ReadRemoteConfig(cachePath)
	if err != nil {
		return "", err
	}
	if repo == ClassicalTUFRepo {
		if rc == nil || rc.Mirror == nil {
			// `cosign initialize` wasn't run, so use the default
			return NormalizeMirror(tuf.DefaultMirror), nil
		}
		return NormalizeMirror(*rc.Mirror), nil
	}
	switch {
	case rc != nil && rc.PQCMirror != nil:
		return NormalizeMirror(*rc.PQCMirror), nil
	case rc == nil || rc.Mirror == nil || NormalizeMirror(*rc.Mirror) == NormalizeMirror(tuf.DefaultMirror):
		return DefaultPQCMirror(), nil
	}
	return "", nil
}

// HasTUFRepo reports whether the given TUF repository is configured.
func HasTUFRepo(repo TUFRepo) (bool, error) {
	mirror, err := configuredMirror(repo, tufCachePath())
	if err != nil {
		return false, err
	}
	return mirror != "", nil
}

// HasPQCRepo reports whether a PQC TUF repository is configured.
func HasPQCRepo() (bool, error) {
	return HasTUFRepo(PQCTUFRepo)
}

func tufCachePath() string {
	if tufCacheDir := env.Getenv(env.VariableTUFRootDir); tufCacheDir != "" { //nolint:forbidigo
		return tufCacheDir
	}
	return tuf.DefaultOptions().CachePath
}

// NewTUFFetcher returns a TUF fetcher that sends the cosign user agent and
// supports file:// mirrors (a local filestore remote for air-gapped use) as
// well as HTTP(S) mirrors.
func NewTUFFetcher() fetcher.Fetcher {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.RegisterProtocol("file", http.NewFileTransport(localFS{}))
	f := fetcher.NewDefaultFetcher().NewFetcherWithRoundTripper(t)
	f.SetHTTPUserAgent(useragent.Get())
	return f
}

// localFS serves file:// URL paths from the local filesystem. A missing file
// is reported as HTTP 404, which the TUF client treats as "no newer metadata".
type localFS struct{}

func (localFS) Open(name string) (http.File, error) {
	// file:///C:/repo has the URL path /C:/repo on Windows.
	if runtime.GOOS == "windows" && len(name) >= 3 && name[0] == '/' && name[2] == ':' {
		name = name[1:]
	}
	return os.Open(filepath.FromSlash(name))
}

func TrustedRoot() (root.TrustedMaterial, error) {
	return TrustedRootWithContext(context.Background())
}

// TrustedRootWithContext returns a trusted root from the classical TUF repository that refreshes until ctx is done.
func TrustedRootWithContext(ctx context.Context) (root.TrustedMaterial, error) {
	return trustedRootForRepo(ctx, ClassicalTUFRepo)
}

// PQCTrustedRoot returns a trusted root from the PQC TUF repository.
func PQCTrustedRoot() (root.TrustedMaterial, error) {
	return PQCTrustedRootWithContext(context.Background())
}

// PQCTrustedRootWithContext returns a trusted root from the PQC TUF repository that refreshes until ctx is done.
func PQCTrustedRootWithContext(ctx context.Context) (root.TrustedMaterial, error) {
	return trustedRootForRepo(ctx, PQCTUFRepo)
}

func trustedRootForRepo(ctx context.Context, repo TUFRepo) (root.TrustedMaterial, error) {
	opts, err := setTUFOptsForRepo(repo)
	if err != nil {
		return nil, fmt.Errorf("error setting TUF options: %w", err)
	}
	tr, err := root.NewLiveTrustedRoot(opts.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("error getting live trusted root: %w", err)
	}
	return tr, nil
}

// SigningConfig returns the signing config from the classical TUF repository.
func SigningConfig() (*root.SigningConfig, error) {
	return signingConfigForRepo(ClassicalTUFRepo)
}

// PQCSigningConfig returns the signing config from the PQC TUF repository.
func PQCSigningConfig() (*root.SigningConfig, error) {
	return signingConfigForRepo(PQCTUFRepo)
}

func signingConfigForRepo(repo TUFRepo) (*root.SigningConfig, error) {
	opts, err := setTUFOptsForRepo(repo)
	if err != nil {
		return nil, fmt.Errorf("error setting TUF options: %w", err)
	}
	sc, err := root.FetchSigningConfigWithOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("error getting signing config from TUF: %w", err)
	}
	return sc, nil
}

func SigningConfigRekorV2() (*root.SigningConfig, error) {
	opts, err := setTUFOpts()
	if err != nil {
		return nil, fmt.Errorf("error setting TUF options: %w", err)
	}
	client, err := tuf.New(opts)
	if err != nil {
		return nil, fmt.Errorf("error creating TUF client: %w", err)
	}
	jsonBytes, err := client.GetTarget("signing_config_rekor_v2.v0.2.json")
	if err != nil {
		return nil, fmt.Errorf("error getting signing config from TUF: %w", err)
	}
	return root.NewSigningConfigFromJSON(jsonBytes)
}

// setTUFOpts returns the TUF options for the classical TUF repository.
func setTUFOpts() (*tuf.Options, error) {
	return setTUFOptsForRepo(ClassicalTUFRepo)
}

// setTUFOptsForRepo sets the TUF cache directory, the mirror URL, and the root.json in the TUF options for the given repository.
// The cache directory is provided by the user as an environment variable TUF_ROOT, or the default $HOME/.sigstore/root is used.
// Both repositories share the cache directory; each mirror is cached in its own subdirectory.
// The mirror URL is provided by the user as an environment variable (TUF_MIRROR or TUF_PQC_MIRROR). If not overridden by the user, the value set during `cosign initialize` in remote.json in the cache directory is used.
// If the repository is not configured, ErrTUFRepoNotConfigured is returned.
// For mirrors other than the classical production mirror, root.json is resolved in order from the environment (TUF_ROOT_JSON or TUF_PQC_ROOT_JSON), the cached root.json, or the embedded root for a known public mirror. We must not use the default embedded prod root.json for custom mirrors.
func setTUFOptsForRepo(repo TUFRepo) (*tuf.Options, error) {
	opts := tuf.DefaultOptions()
	opts.CachePath = tufCachePath()

	opts.Fetcher = NewTUFFetcher()

	mirror, err := configuredMirror(repo, opts.CachePath)
	if err != nil {
		return nil, fmt.Errorf("error setting TUF mirror: %w", err)
	}
	if mirror == "" {
		return nil, fmt.Errorf("%s %w (run `cosign initialize`)", repo, ErrTUFRepoNotConfigured)
	}
	opts.RepositoryBaseURL = mirror
	if repo == ClassicalTUFRepo && mirror == NormalizeMirror(tuf.DefaultMirror) {
		// Using the default mirror, so just use the embedded root.json.
		return opts, nil
	}
	if err := setTUFRootJSON(repo, opts); err != nil {
		return nil, fmt.Errorf("error setting root: %w", err)
	}
	return opts, nil
}

func setTUFRootJSON(repo TUFRepo, opts *tuf.Options) error {
	envVar := env.VariableTUFRootJSON
	if repo == PQCTUFRepo {
		envVar = env.VariableTUFPQCRootJSON
	}
	// TUF root set by the environment
	if tufRootJSON := env.Getenv(envVar); tufRootJSON != "" { //nolint:forbidigo
		rootJSONBytes, err := os.ReadFile(tufRootJSON)
		if err != nil {
			return fmt.Errorf("error reading root.json given by %s", envVar)
		}
		opts.Root = rootJSONBytes
		return nil
	}
	// Look for cached root.json
	cachedRootJSON := filepath.Join(opts.CachePath, tuf.URLToPath(opts.RepositoryBaseURL), "root.json")
	if _, err := os.Stat(cachedRootJSON); !os.IsNotExist(err) {
		rootJSONBytes, err := os.ReadFile(cachedRootJSON)
		if err != nil {
			return fmt.Errorf("error reading cached root.json")
		}
		opts.Root = rootJSONBytes
		return nil
	}
	if embedded := EmbeddedRoot(repo, opts.RepositoryBaseURL); embedded != nil {
		opts.Root = embedded
		return nil
	}
	return fmt.Errorf("could not find cached root.json")
}
