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

//go:build e2e && pqc

package test

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli"
	"github.com/stretchr/testify/require"
)

// runCosign runs a cosign command as the binary would.
func runCosign(args ...string) error {
	cmd := cli.New()
	cmd.SilenceUsage = true
	cmd.SetArgs(args)
	return cmd.Execute()
}

// TestPQC signs and verifies with ML-DSA using the services that e2e_test_pqc.sh starts.
func TestPQC(t *testing.T) {
	oidcURL := getEnvWithFallback("OIDC_URL", "http://localhost:8080")
	rekorPubKeyPath := os.Getenv("REKOR_PUBLIC_KEY") //nolint: forbidigo
	require.NotEmpty(t, rekorPubKeyPath, "REKOR_PUBLIC_KEY must be the path to Rekor's public key")

	td := t.TempDir()
	t.Setenv("COSIGN_PASSWORD", string(keyPass))
	t.Setenv("TUF_ROOT", filepath.Join(td, "tuf"))

	download := func(url, filename string) string {
		file := filepath.Join(td, filename)
		f, err := os.Create(file)
		require.NoError(t, err)
		defer f.Close()
		require.NoError(t, downloadFile(url, f))
		return file
	}
	fulcioChainPath := download(fulcioURL+"/api/v1/rootCert", "fulcio.pem")
	tsaChainPath := download(tsaURL+"/api/v1/timestamp/certchain", "tsa.pem")
	tokenArg := "--identity-token=" + download(oidcURL+"/token?issuer="+oidcURL, "token")

	startTime := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	service := func(url, apiVersion string) string {
		return "url=" + url + ",api-version=" + apiVersion + ",start-time=" + startTime + ",operator=e2e"
	}
	createSigningConfig := func(filename string, args ...string) string {
		file := filepath.Join(td, filename)
		require.NoError(t, runCosign(append([]string{"signing-config", "create", "--out=" + file}, args...)...))
		return file
	}
	loggedConfigPath := createSigningConfig("logged.json",
		"--rekor="+service(rekorURL, "3"), "--rekor-config=ANY")
	unloggedConfigPath := createSigningConfig("unlogged.json",
		"--fulcio="+service(fulcioURL, "1"), "--tsa="+service(tsaURL+"/api/v1/timestamp", "1"), "--tsa-config=ANY")

	trustedRootPath := filepath.Join(td, "trusted_root.json")
	require.NoError(t, runCosign("trusted-root", "create",
		"--fulcio=url="+fulcioURL+",certificate-chain="+fulcioChainPath,
		"--tsa=url="+tsaURL+",certificate-chain="+tsaChainPath,
		"--rekor=url="+rekorURL+",public-key="+rekorPubKeyPath+",start-time="+startTime+",origin="+strings.TrimPrefix(rekorURL, "http://"),
		"--out="+trustedRootPath))
	trustedRootArg := "--trusted-root=" + trustedRootPath

	keyPair := func(algorithm string) (string, string) {
		prefix := filepath.Join(t.TempDir(), "cosign")
		require.NoError(t, runCosign("generate-key-pair", "--algorithm="+algorithm, "--output-key-prefix="+prefix))
		return "--key=" + prefix + ".key", "--key=" + prefix + ".pub"
	}
	signKeyArg, verifyKeyArg := keyPair("mldsa-44")
	_, otherKeyArg := keyPair("mldsa-44")
	identityArgs := []string{"--certificate-oidc-issuer=" + oidcURL, "--certificate-identity=" + certID, trustedRootArg}
	otherIdentityArgs := []string{"--certificate-oidc-issuer=" + oidcURL, "--certificate-identity=other@bar.com", trustedRootArg}

	blobPath := mkfile("hello", td, t)
	predicatePath := mkfile("{}", td, t)
	repo, stop := reg(t)
	t.Cleanup(stop)

	for _, flow := range []struct {
		name       string
		signArgs   []string
		verifyArgs []string
		rejectArgs []string
		rejectErr  string
		unlogged   bool
	}{
		{
			name:       "logged with a key",
			signArgs:   []string{signKeyArg, "--signing-config=" + loggedConfigPath, trustedRootArg},
			verifyArgs: []string{verifyKeyArg, trustedRootArg},
			rejectArgs: []string{otherKeyArg, trustedRootArg},
			rejectErr:  "no matching trusted public key",
		},
		{
			name:       "logged with an identity",
			signArgs:   []string{tokenArg, "--signing-config=" + loggedConfigPath, trustedRootArg},
			verifyArgs: identityArgs,
			rejectArgs: otherIdentityArgs,
			rejectErr:  "no matching CertificateIdentity found",
		},
		{
			name:       "key",
			signArgs:   []string{signKeyArg, "--no-signing-config"},
			verifyArgs: []string{verifyKeyArg},
			rejectArgs: []string{otherKeyArg},
			rejectErr:  "no matching trusted public key",
			unlogged:   true,
		},
		{
			name:       "key with a timestamp",
			signArgs:   []string{signKeyArg, "--signing-config=" + unloggedConfigPath, trustedRootArg},
			verifyArgs: []string{verifyKeyArg, "--timestamp-threshold=1", trustedRootArg},
			rejectArgs: []string{otherKeyArg, "--timestamp-threshold=1", trustedRootArg},
			rejectErr:  "no matching trusted public key",
			unlogged:   true,
		},
		{
			name:       "certificate",
			signArgs:   []string{tokenArg, "--signing-config=" + unloggedConfigPath, trustedRootArg},
			verifyArgs: identityArgs,
			rejectArgs: otherIdentityArgs,
			rejectErr:  "no matching CertificateIdentity found",
			unlogged:   true,
		},
	} {
		for _, tc := range []struct {
			sign     string
			signArgs []string
			verify   string
			image    bool
		}{
			{sign: "sign", verify: "verify", image: true},
			{sign: "attest", signArgs: []string{"--predicate=" + predicatePath}, verify: "verify-attestation", image: true},
			{sign: "sign-blob", verify: "verify-blob"},
			{sign: "attest-blob", signArgs: []string{"--predicate=" + predicatePath}, verify: "verify-blob-attestation"},
		} {
			t.Run(flow.name+"/"+tc.sign, func(t *testing.T) {
				artifact := blobPath
				var artifactArgs []string
				if tc.image {
					ref, desc, cleanup := mkimage(t, path.Join(repo, "cosign-e2e-pqc"))
					t.Cleanup(cleanup)
					artifact = ref.Context().Digest(desc.Digest.String()).String()
				} else {
					artifactArgs = append(artifactArgs, "--bundle="+filepath.Join(t.TempDir(), "bundle.json"))
				}
				artifactArgs = append(artifactArgs, artifact)
				require.NoError(t, runCosign(slices.Concat([]string{tc.sign, "--yes", "--experimental-pqc"}, flow.signArgs, tc.signArgs, artifactArgs)...))

				verify := func(args ...string) error {
					return runCosign(slices.Concat([]string{tc.verify, "--experimental-pqc-only"}, args, artifactArgs)...)
				}
				var logArgs []string
				if flow.unlogged {
					require.ErrorContains(t, verify(append(flow.verifyArgs, trustedRootArg)...), "does not contain a transparency log proof")
					logArgs = append(logArgs, "--rekor-threshold=0")
				}
				require.NoError(t, verify(append(logArgs, flow.verifyArgs...)...))
				require.ErrorContains(t, verify(append(logArgs, flow.rejectArgs...)...), flow.rejectErr)
			})
		}
	}

	// Signing without a log also supports the larger parameter sets
	for _, algorithm := range []string{"mldsa-65", "mldsa-87"} {
		t.Run(algorithm, func(t *testing.T) {
			bundleArg := "--bundle=" + filepath.Join(t.TempDir(), "bundle.json")
			signArgs := []string{"sign-blob", "--yes", "--experimental-pqc", "--signing-config=" + unloggedConfigPath, trustedRootArg, bundleArg, blobPath}
			verifyArgs := []string{"verify-blob", "--experimental-pqc-only", "--rekor-threshold=0", bundleArg, blobPath}

			signKeyArg, verifyKeyArg := keyPair(algorithm)
			require.NoError(t, runCosign(append(signArgs, signKeyArg)...))
			require.NoError(t, runCosign(append(verifyArgs, verifyKeyArg, "--timestamp-threshold=1", trustedRootArg)...))

			require.NoError(t, runCosign(append(signArgs, tokenArg, "--signing-algorithm="+algorithm)...))
			require.NoError(t, runCosign(append(verifyArgs, identityArgs...)...))
		})
	}
}
