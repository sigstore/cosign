//
// Copyright 2021 The Sigstore Authors.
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

package initialize

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/internal/ui"
	"github.com/sigstore/cosign/v4/pkg/blob"
	"github.com/sigstore/cosign/v4/pkg/cosign"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	tufroot "github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

// RepoSpec describes one TUF repository to initialize.
type RepoSpec struct {
	// Mirror is the TUF repository base URL.
	Mirror string
	// Root is a path or URL to the initial root.json. If empty, the embedded
	// root for a known public mirror is used.
	Root string
	// RootChecksum is the expected checksum of Root.
	RootChecksum string

	// skipRootChecksumValidation preserves the behavior of DoInitialize,
	// which never validated the root checksum.
	skipRootChecksumValidation bool
}

// DefaultRepos returns the public-instance classical and PQC repositories.
// The PQC repository is nil until a production PQC TUF repository exists.
func DefaultRepos() (classical, pqc *RepoSpec) {
	classical = &RepoSpec{Mirror: tuf.DefaultMirror}
	if m := cosign.DefaultPQCMirror(); m != "" {
		pqc = &RepoSpec{Mirror: m}
	}
	return classical, pqc
}

// StagingRepos returns the public staging classical and PQC repositories.
func StagingRepos() (classical, pqc *RepoSpec) {
	return &RepoSpec{Mirror: tuf.StagingMirror}, &RepoSpec{Mirror: tuf.StagingPQCMirror}
}

// IsDefaultClassical reports whether the classical repository spec is the
// production public-good repository with its embedded root.
func IsDefaultClassical(classical *RepoSpec) bool {
	return classical != nil && classical.Root == "" &&
		(classical.Mirror == "" || cosign.NormalizeMirror(classical.Mirror) == cosign.NormalizeMirror(tuf.DefaultMirror))
}

// DoInitialize initializes the local TUF cache with a classical repository.
// With no root and the default (or empty) mirror, the public-instance
// repositories are initialized, as with DoInitializeDefault.
func DoInitialize(ctx context.Context, root, mirror string) error {
	return doInitializeClassical(ctx, &RepoSpec{Mirror: mirror, Root: root, skipRootChecksumValidation: true})
}

// DoInitializeWithRootChecksum is DoInitialize with a checksum for the root.
func DoInitializeWithRootChecksum(ctx context.Context, root, mirror, rootChecksum string) error {
	return doInitializeClassical(ctx, &RepoSpec{Mirror: mirror, Root: root, RootChecksum: rootChecksum})
}

func doInitializeClassical(ctx context.Context, classical *RepoSpec) error {
	if IsDefaultClassical(classical) {
		return DoInitializeDefault(ctx)
	}
	return DoInitializeRepos(ctx, classical, nil)
}

// DoInitializeDefault initializes the public-instance classical and PQC
// repositories. While no production PQC repository exists, only the classical
// repository is initialized and pqc_mirror is left out of remote.json, so that
// the production PQC repository is picked up once it exists.
func DoInitializeDefault(ctx context.Context) error {
	classical, pqc := DefaultRepos()
	return doInitializeRepos(ctx, classical, pqc, pqc == nil)
}

// DoInitializeStaging initializes the public staging classical and PQC repositories.
func DoInitializeStaging(ctx context.Context) error {
	classical, pqc := StagingRepos()
	return DoInitializeRepos(ctx, classical, pqc)
}

// DoInitializeRepos initializes the given classical and PQC TUF repositories
// and records them in remote.json, replacing any previously configured set.
// A nil spec means that repository is not configured. Every requested
// repository must initialize successfully, including the signing config for
// PQC; otherwise nothing is recorded and the previous configuration stays in
// place.
func DoInitializeRepos(ctx context.Context, classical, pqc *RepoSpec) error {
	return doInitializeRepos(ctx, classical, pqc, false)
}

// doInitializeRepos implements DoInitializeRepos. If pqcPending is set and pqc
// is nil, pqc_mirror is left out of remote.json rather than written as "", to
// record that PQC has not been initialized yet rather than disabled.
func doInitializeRepos(ctx context.Context, classical, pqc *RepoSpec, pqcPending bool) error {
	if classical == nil && pqc == nil {
		return errors.New("at least one TUF repository must be specified")
	}
	cachePath := tuf.DefaultOptions().CachePath
	if tufCacheDir := env.Getenv(env.VariableTUFRootDir); tufCacheDir != "" { //nolint:forbidigo
		cachePath = tufCacheDir
	}
	if err := os.MkdirAll(cachePath, 0o700); err != nil {
		return fmt.Errorf("creating cache directory: %w", err)
	}

	remote := map[string]string{cosign.RemoteMirrorKey: "", cosign.RemotePQCMirrorKey: ""}
	if classical != nil {
		mirror, err := initializeRepo(ctx, cachePath, cosign.ClassicalTUFRepo, classical)
		if err != nil {
			return err
		}
		remote[cosign.RemoteMirrorKey] = mirror
	}
	if pqc != nil {
		mirror, err := initializeRepo(ctx, cachePath, cosign.PQCTUFRepo, pqc)
		if err != nil {
			return err
		}
		remote[cosign.RemotePQCMirrorKey] = mirror
	}

	if pqc == nil && pqcPending {
		delete(remote, cosign.RemotePQCMirrorKey)
	}

	// Record the configured repositories last, so that a failure above leaves
	// the previous configuration in place.
	return writeRemote(cachePath, remote)
}

// initializeRepo fetches and caches the trusted root and signing config of a
// single TUF repository and returns its normalized mirror URL. Each mirror is
// cached in its own subdirectory of the cache directory.
func initializeRepo(ctx context.Context, cachePath string, repo cosign.TUFRepo, spec *RepoSpec) (string, error) {
	mirror := cosign.NormalizeMirror(spec.Mirror)
	if mirror == "" {
		if repo == cosign.PQCTUFRepo {
			return "", errors.New("a PQC TUF mirror is required")
		}
		mirror = cosign.NormalizeMirror(tuf.DefaultMirror)
	}

	opts := tuf.DefaultOptions()
	opts.CachePath = cachePath
	opts.RepositoryBaseURL = mirror
	opts.Fetcher = cosign.NewTUFFetcher()
	switch {
	case spec.Root != "":
		rootFileBytes, err := loadRoot(spec)
		if err != nil {
			return "", err
		}
		opts.Root = rootFileBytes
	case cosign.EmbeddedRoot(repo, mirror) != nil:
		opts.Root = cosign.EmbeddedRoot(repo, mirror)
	case repo == cosign.PQCTUFRepo:
		return "", fmt.Errorf("a root.json is required for PQC TUF mirror %s", mirror)
	}

	// Cache the signing config from the TUF repository
	if _, err := tufroot.FetchSigningConfigWithOptions(opts); err != nil {
		if repo == cosign.PQCTUFRepo {
			return "", fmt.Errorf("fetching signing_config.json from PQC TUF mirror %s: %w", mirror, err)
		}
		ui.Warnf(ctx, "Could not fetch signing_config.json from the TUF mirror (encountered error: %v). It is recommended to use a signing config file rather than provide service URLs when signing.", err)
	}

	// Cache the trusted root from the TUF repository
	liveCtx, cancelLive := context.WithCancel(ctx)
	defer cancelLive()
	if _, err := tufroot.NewLiveTrustedRoot(opts.WithContext(liveCtx)); err != nil {
		return "", fmt.Errorf("fetching trusted_root.json from %s TUF mirror %s: %w", repo, mirror, err)
	}
	return mirror, nil
}

func loadRoot(spec *RepoSpec) ([]byte, error) {
	if !spec.skipRootChecksumValidation {
		if spec.RootChecksum == "" && (strings.HasPrefix(spec.Root, "http://") || strings.HasPrefix(spec.Root, "https://")) {
			fmt.Fprintln(os.Stderr, options.RootWithoutChecksumDeprecation)
		}
		if spec.RootChecksum != "" {
			return blob.LoadFileOrURLWithChecksum(spec.Root, spec.RootChecksum)
		}
	}
	return blob.LoadFileOrURL(spec.Root)
}

// writeRemote atomically writes remote.json to the cache directory.
func writeRemote(cachePath string, remote map[string]string) error {
	remoteBytes, err := json.Marshal(remote)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(cachePath, ".remote-*.json")
	if err != nil {
		return fmt.Errorf("storing remote: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(remoteBytes); err != nil {
		tmp.Close()
		return fmt.Errorf("storing remote: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("storing remote: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(cachePath, cosign.RemoteFileName)); err != nil {
		return fmt.Errorf("storing remote: %w", err)
	}
	return nil
}
