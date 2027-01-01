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

package options

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sigstore/cosign/v4/internal/pkg/cosign"
)

// ExperimentalPQCOnlyFlagUsage describes the --experimental-pqc-only CLI flag.
const ExperimentalPQCOnlyFlagUsage = "EXPERIMENTAL: accept only Sigstore v2 bundles signed with post-quantum (ML-DSA) algorithms and reject v1 bundles. " +
	"WARNING: experimental feature subject to breaking changes without notice."

type CommonVerifyOptions struct {
	MaxWorkers            int
	TrustedRootPath       string
	AllowCertificateChain bool
	// RekorThreshold is the minimum number of verified transparency log
	// entries. 0 skips transparency log verification.
	RekorThreshold int
	// TimestampThreshold is the minimum number of verified RFC3161 signed
	// timestamps. After ResolveThresholds, it is 0 unless
	// --timestamp-threshold was set explicitly.
	TimestampThreshold  int
	ExperimentalPQCOnly bool
}

func (o *CommonVerifyOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().IntVar(&o.RekorThreshold, "rekor-threshold", 1,
		"minimum number of verified transparency log entries. Set to 0 to skip transparency log verification, to be used when an artifact signature "+
			"has not been uploaded to the transparency log. Artifacts cannot be publicly verified when not included in a log. "+
			"If a v2 bundle has a log proof, the proof is verified even when set to 0")

	cmd.Flags().IntVar(&o.TimestampThreshold, "timestamp-threshold", 1,
		"minimum number of verified RFC3161 signed timestamps. When not set explicitly, signed timestamps are required only for bundles with "+
			"Rekor v2 entries and no Rekor v1 entries. Set to 0 to not require signed timestamps, except for certificate-signed bundles with only "+
			"Rekor v2 entries, which still require one unless --rekor-threshold=0 because they have no other trusted time. With both thresholds "+
			"set to 0, certificates are checked against the current time. v2 bundles signed with a certificate and no transparency log always "+
			"require at least one")

	cmd.Flags().IntVar(&o.MaxWorkers, "max-workers", cosign.DefaultMaxWorkers,
		"the amount of maximum workers for parallel executions")
	_ = cmd.RegisterFlagCompletionFunc("max-workers", cobra.NoFileCompletions)

	cmd.Flags().StringVar(&o.TrustedRootPath, "trusted-root", "",
		"Path to a Sigstore TrustedRoot JSON file")
	_ = cmd.MarkFlagFilename("trusted-root", "json")

	cmd.Flags().BoolVar(&o.AllowCertificateChain, "allow-certificate-chain", false,
		"allow X.509 certificate chains in bundle verification material for v0.3+ bundles")

	cmd.Flags().BoolVar(&o.ExperimentalPQCOnly, "experimental-pqc-only", false,
		ExperimentalPQCOnlyFlagUsage)
}

var verifyOutputTypes = []string{"json", "text"} // First one is the default

// ResolveThresholds validates --rekor-threshold and --timestamp-threshold.
// It must be called after flags are parsed. When --timestamp-threshold is not
// set explicitly, TimestampThreshold is reset to 0, so signed timestamps are
// required only for bundles that have Rekor v2 entries and no Rekor v1
// entries.
func (o *CommonVerifyOptions) ResolveThresholds(flags *pflag.FlagSet) error {
	if o.RekorThreshold < 0 {
		return fmt.Errorf("--rekor-threshold must be at least 0")
	}
	if o.TimestampThreshold < 0 {
		return fmt.Errorf("--timestamp-threshold must be at least 0")
	}
	if err := checkRemovedVerifyEnv(); err != nil {
		return err
	}
	if !flags.Changed("timestamp-threshold") {
		o.TimestampThreshold = 0
	}
	return nil
}

const trustedRootMigrationMsg = "use --trusted-root (created with 'cosign trusted-root create') or TUF instead, and unset it"

// removedVerifyEnv lists verification environment variables removed in v4,
// with migration guidance for each. Without this check, leftover variables
// would be silently ignored (e.g., COSIGN_USE_SIGNED_TIMESTAMPS=true would
// stop requiring signed timestamps, and SIGSTORE_* trust-root overrides would
// silently fall back to the public-good TUF root).
var removedVerifyEnv = []struct{ name, message string }{
	{"COSIGN_INSECURE_IGNORE_TLOG", "if it is true, set COSIGN_REKOR_THRESHOLD=0 instead; otherwise unset it"},
	{"COSIGN_PRIVATE_INFRASTRUCTURE", "if it is true, set COSIGN_REKOR_THRESHOLD=0 instead; otherwise unset it"},
	{"COSIGN_USE_SIGNED_TIMESTAMPS", "if it is true, set COSIGN_TIMESTAMP_THRESHOLD=1 instead; otherwise unset it"},
	{"SIGSTORE_CT_LOG_PUBLIC_KEY_FILE", trustedRootMigrationMsg},
	{"SIGSTORE_ROOT_FILE", trustedRootMigrationMsg},
	{"SIGSTORE_REKOR_PUBLIC_KEY", trustedRootMigrationMsg},
	{"SIGSTORE_TSA_CERTIFICATE_FILE", trustedRootMigrationMsg},
}

// IsRemovedVerifyEnv reports whether name is a verification environment
// variable that was removed in v4.
func IsRemovedVerifyEnv(name string) bool {
	for _, v := range removedVerifyEnv {
		if v.name == name {
			return true
		}
	}
	return false
}

func checkRemovedVerifyEnv() error {
	for _, v := range removedVerifyEnv {
		if _, ok := os.LookupEnv(v.name); ok { //nolint:forbidigo // removed variables are not registered in pkg/cosign/env
			return fmt.Errorf("%s is no longer supported: %s", v.name, v.message)
		}
	}
	return nil
}

// VerifyOptions is the top level wrapper for the `verify` command.
type VerifyOptions struct {
	Key         string
	CheckClaims bool
	Output      string
	LocalImage  bool

	CommonVerifyOptions CommonVerifyOptions
	SecurityKey         SecurityKeyOptions
	CertVerify          CertVerifyOptions
	Registry            RegistryOptions

	AnnotationOptions
}

var _ Interface = (*VerifyOptions)(nil)

// AddFlags implements Interface
func (o *VerifyOptions) AddFlags(cmd *cobra.Command) {
	o.SecurityKey.AddFlags(cmd)
	o.CertVerify.AddFlags(cmd)
	o.Registry.AddFlags(cmd)
	o.AnnotationOptions.AddFlags(cmd)
	o.CommonVerifyOptions.AddFlags(cmd)

	cmd.Flags().StringVar(&o.Key, "key", "",
		"path to the public key file, KMS URI or Kubernetes Secret")
	_ = cmd.MarkFlagFilename("key", publicKeyExts...)

	cmd.Flags().BoolVar(&o.CheckClaims, "check-claims", true,
		"whether to check the claims found")

	cmd.Flags().StringVarP(&o.Output, "output", "o", verifyOutputTypes[0],
		"output format for the signing image information ("+strings.Join(verifyOutputTypes, "|")+")")
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(verifyOutputTypes, cobra.ShellCompDirectiveNoFileComp))

	cmd.Flags().BoolVar(&o.LocalImage, "local-image", false,
		"whether the specified image is a path to an image saved locally via 'cosign save'")
}

// VerifyAttestationOptions is the top level wrapper for the `verify attestation` command.
type VerifyAttestationOptions struct {
	Key         string
	CheckClaims bool
	Output      string

	CommonVerifyOptions CommonVerifyOptions
	SecurityKey         SecurityKeyOptions
	CertVerify          CertVerifyOptions
	Registry            RegistryOptions
	Predicate           PredicateRemoteOptions
	Policies            []string
	LocalImage          bool
}

var _ Interface = (*VerifyAttestationOptions)(nil)

// AddFlags implements Interface
func (o *VerifyAttestationOptions) AddFlags(cmd *cobra.Command) {
	o.SecurityKey.AddFlags(cmd)
	o.CertVerify.AddFlags(cmd)
	o.Registry.AddFlags(cmd)
	o.Predicate.AddFlags(cmd)
	o.CommonVerifyOptions.AddFlags(cmd)

	cmd.Flags().StringVar(&o.Key, "key", "",
		"path to the public key file, KMS URI or Kubernetes Secret")
	_ = cmd.MarkFlagFilename("key", publicKeyExts...)

	cmd.Flags().BoolVar(&o.CheckClaims, "check-claims", true,
		"whether to check the claims found")

	cmd.Flags().StringSliceVar(&o.Policies, "policy", nil,
		"specify CUE or Rego files with policies to be used for validation")
	_ = cmd.MarkFlagFilename("policy", "cue", "rego")

	cmd.Flags().StringVarP(&o.Output, "output", "o", verifyOutputTypes[0],
		"output format for the signing image information ("+strings.Join(verifyOutputTypes, "|")+")")
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(verifyOutputTypes, cobra.ShellCompDirectiveNoFileComp))

	cmd.Flags().BoolVar(&o.LocalImage, "local-image", false,
		"whether the specified image is a path to an image saved locally via 'cosign save'")
}

// VerifyBlobOptions is the top level wrapper for the `verify blob` command.
type VerifyBlobOptions struct {
	Key        string
	BundlePath string

	SecurityKey         SecurityKeyOptions
	CertVerify          CertVerifyOptions
	CommonVerifyOptions CommonVerifyOptions
}

var _ Interface = (*VerifyBlobOptions)(nil)

// AddFlags implements Interface
func (o *VerifyBlobOptions) AddFlags(cmd *cobra.Command) {
	o.SecurityKey.AddFlags(cmd)
	o.CertVerify.AddFlags(cmd)
	o.CommonVerifyOptions.AddFlags(cmd)

	cmd.Flags().StringVar(&o.Key, "key", "",
		"path to the public key file, KMS URI or Kubernetes Secret")
	_ = cmd.MarkFlagFilename("key", publicKeyExts...)

	cmd.Flags().StringVar(&o.BundlePath, "bundle", "",
		"path to bundle FILE")
	_ = cmd.MarkFlagFilename("bundle", bundleExts...)
	_ = cmd.MarkFlagRequired("bundle")
}

// VerifyBlobAttestationOptions is the top level wrapper for the `verify-blob-attestation` command.
type VerifyBlobAttestationOptions struct {
	Key        string
	BundlePath string

	PredicateOptions
	CheckClaims bool

	SecurityKey         SecurityKeyOptions
	CertVerify          CertVerifyOptions
	CommonVerifyOptions CommonVerifyOptions

	Digest    string
	DigestAlg string
}

var _ Interface = (*VerifyBlobAttestationOptions)(nil)

// AddFlags implements Interface
func (o *VerifyBlobAttestationOptions) AddFlags(cmd *cobra.Command) {
	o.PredicateOptions.AddFlags(cmd)
	o.SecurityKey.AddFlags(cmd)
	o.CertVerify.AddFlags(cmd)
	o.CommonVerifyOptions.AddFlags(cmd)

	cmd.Flags().StringVar(&o.Key, "key", "",
		"path to the public key file, KMS URI or Kubernetes Secret")
	_ = cmd.MarkFlagFilename("key", publicKeyExts...)

	cmd.Flags().StringVar(&o.BundlePath, "bundle", "",
		"path to bundle FILE")
	_ = cmd.MarkFlagFilename("bundle", bundleExts...)
	_ = cmd.MarkFlagRequired("bundle")

	cmd.Flags().BoolVar(&o.CheckClaims, "check-claims", true,
		"if true, verifies the digest exists in the in-toto subject (using either the provided digest and digest algorithm or the provided blob's sha256 digest). If false, only the DSSE envelope is verified.")

	cmd.Flags().StringVar(&o.Digest, "digest", "",
		"Digest to use for verifying in-toto subject (instead of providing a blob)")
	_ = cmd.RegisterFlagCompletionFunc("digest", cobra.NoFileCompletions)

	cmd.Flags().StringVar(&o.DigestAlg, "digestAlg", "",
		"Digest algorithm to use for verifying in-toto subject (instead of providing a blob)")
	_ = cmd.RegisterFlagCompletionFunc("digestAlg", cobra.FixedCompletions([]string{"sha256", "sha384", "sha512"}, cobra.ShellCompDirectiveNoFileComp))
}
