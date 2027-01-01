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

package cli

import (
	"crypto/x509"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v4/internal/test"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestExperimentalPQCOnlyFlagRegisteredAndWired(t *testing.T) {
	for _, cmd := range []*cobra.Command{
		Verify(),
		VerifyAttestation(),
		VerifyBlob(),
		VerifyBlobAttestation(),
	} {
		t.Run("flag/"+cmd.CommandPath(), func(t *testing.T) {
			f := cmd.Flags().Lookup("experimental-pqc-only")
			require.NotNil(t, f, "expected --experimental-pqc-only flag")
			require.Equal(t, "false", f.DefValue)
			require.Contains(t, f.Usage, "EXPERIMENTAL")
			require.Contains(t, f.Usage, "breaking changes")
		})
	}

	// Verify end-to-end Cobra -> Exec wiring across all verify commands (flag + env var).
	execCases := []struct {
		name    string
		newCmd  func() *cobra.Command
		args    []string
		wantErr string
	}{
		{"verify flag", Verify, []string{"--experimental-pqc-only", "--sk", "example.com/img"}, "--sk"},
		{"verify-attestation flag", VerifyAttestation, []string{"--experimental-pqc-only", "--sk", "example.com/img"}, "--sk"},
		{"verify-blob flag", VerifyBlob, []string{"--experimental-pqc-only", "--sk", "--bundle", "b.json", "blob"}, "--sk"},
		{"verify-blob-attestation flag", VerifyBlobAttestation, []string{"--experimental-pqc-only", "--sk", "--bundle", "b.json", "blob"}, "--sk"},
	}
	for _, tc := range execCases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.newCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	t.Run("COSIGN_EXPERIMENTAL_PQC_ONLY env binding", func(t *testing.T) {
		t.Setenv("COSIGN_EXPERIMENTAL_PQC_ONLY", "true")
		cmd := VerifyBlob()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs([]string{"--sk", "--bundle", "b.json", "blob"})
		require.ErrorContains(t, cmd.Execute(), "--experimental-pqc-only")
	})
}

func TestPQCWithoutLog(t *testing.T) {
	td := t.TempDir()
	t.Setenv("COSIGN_PASSWORD", "")
	t.Setenv("TUF_ROOT", filepath.Join(td, "tuf"))
	keyPrefix := filepath.Join(td, "cosign")
	require.NoError(t, execSilent(GenerateKeyPair(), "--algorithm=mldsa-65", "--output-key-prefix="+keyPrefix))
	writeFile := func(name string, contents []byte) string {
		path := filepath.Join(td, name)
		require.NoError(t, os.WriteFile(path, contents, 0600))
		return path
	}
	blobPath := writeFile("blob.txt", []byte("hello"))
	predicatePath := writeFile("predicate.json", []byte("{}"))

	tsa := test.StartMLDSATimestampAuthority(t)
	ca := test.StartMLDSACertificateAuthority(t)
	signingConfig, err := test.NewUnloggedSigningConfig(t, tsa.URI).AddFulcioCertificateAuthorityURLs(ca.Service()).MarshalJSON()
	require.NoError(t, err)
	trustedRoot, err := root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{&ca.FulcioCertificateAuthority}, nil, []root.TimestampingAuthority{tsa}, nil)
	require.NoError(t, err)
	trustedRootBytes, err := trustedRoot.MarshalJSON()
	require.NoError(t, err)
	trustedRootPath := writeFile("trusted_root.json", trustedRootBytes)
	serviceArgs := []string{"--signing-config=" + writeFile("signing_config.json", signingConfig), "--trusted-root=" + trustedRootPath}

	pubPEM, err := os.ReadFile(keyPrefix + ".pub")
	require.NoError(t, err)
	pub, err := cryptoutils.UnmarshalPEMToPublicKey(pubPEM)
	require.NoError(t, err)
	leaf, err := ca.Issue(pub)
	require.NoError(t, err)
	leafPEM, err := cryptoutils.MarshalCertificateToPEM(leaf)
	require.NoError(t, err)
	chainPEM, err := cryptoutils.MarshalCertificatesToPEM([]*x509.Certificate{ca.Intermediates[0], ca.Root})
	require.NoError(t, err)
	certificateArgs := []string{"--certificate=" + writeFile("leaf.pem", leafPEM), "--certificate-chain=" + writeFile("chain.pem", chainPEM)}

	signKeyArgs, verifyKeyArgs := []string{"--key=" + keyPrefix + ".key"}, []string{"--key=" + keyPrefix + ".pub"}
	identityArgs := []string{"--certificate-oidc-issuer=" + test.PQCIssuer, "--certificate-identity=" + test.PQCIdentity, "--trusted-root=" + trustedRootPath}

	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(srv.Close)
	newImage := func(t *testing.T) string {
		img, err := random.Image(128, 1)
		require.NoError(t, err)
		digest, err := img.Digest()
		require.NoError(t, err)
		ref, err := name.NewDigest(fmt.Sprintf("%s/pqc@%s", strings.TrimPrefix(srv.URL, "http://"), digest), name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.Write(ref, img))
		return ref.String()
	}

	for _, config := range []struct {
		name       string
		signArgs   []string
		verifyArgs []string
	}{
		{
			name:       "key without services",
			signArgs:   append(signKeyArgs, "--no-signing-config"),
			verifyArgs: verifyKeyArgs,
		},
		{
			name:       "key with a timestamp",
			signArgs:   slices.Concat(signKeyArgs, serviceArgs),
			verifyArgs: append(verifyKeyArgs, "--timestamp-threshold=1", "--trusted-root="+trustedRootPath),
		},
		{
			name:       "certificate from Fulcio",
			signArgs:   append(serviceArgs, "--identity-token="+test.FakeIdentityToken()),
			verifyArgs: identityArgs,
		},
		{
			name:       "certificate for a key",
			signArgs:   slices.Concat(signKeyArgs, serviceArgs, certificateArgs),
			verifyArgs: identityArgs,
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
			t.Run(tc.sign+" "+config.name, func(t *testing.T) {
				artifact := blobPath
				var bundleArgs []string
				if tc.image {
					artifact = newImage(t)
				} else {
					bundleArgs = []string{"--bundle=" + filepath.Join(t.TempDir(), "bundle.json")}
				}
				signArgs := slices.Concat([]string{tc.sign, "--experimental-pqc"}, config.signArgs, tc.signArgs, bundleArgs, []string{artifact})
				require.NoError(t, execSilent(New(), signArgs...))

				verifyArgs := slices.Concat([]string{tc.verify}, config.verifyArgs, bundleArgs, []string{artifact})
				require.NoError(t, execSilent(New(), append(verifyArgs, "--rekor-threshold=0")...))
				require.NoError(t, execSilent(New(), append(verifyArgs, "--rekor-threshold=0", "--experimental-pqc-only")...))
				if slices.Contains(config.verifyArgs, "--trusted-root="+trustedRootPath) {
					require.ErrorContains(t, execSilent(New(), verifyArgs...), "does not contain a transparency log proof")
				}
			})
		}
	}
}
