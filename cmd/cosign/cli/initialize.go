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

package cli

import (
	"errors"

	"github.com/sigstore/cosign/v4/cmd/cosign/cli/initialize"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/spf13/cobra"
)

func Initialize() *cobra.Command {
	o := &options.InitializeOptions{}

	cmd := &cobra.Command{
		Use:   "initialize",
		Short: "Initializes SigStore root to retrieve trusted certificate and key targets for verification",
		Long: `Initializes SigStore root to retrieve trusted certificate and key targets for verification.

Cosign can be initialized with up to two TUF repositories: a classical repository and a
post-quantum (PQC) repository distributing ML-DSA trust material. Each run replaces the
configured set of repositories.

The following options are used by default:
 - The current trusted Sigstore TUF roots are embedded inside cosign at the time of release.
 - SigStore remote TUF repository is pulled from the CDN mirror at tuf-repo-cdn.sigstore.dev.
 - The public PQC TUF repository is also initialized once it is available.

To provide an out-of-band trusted initial root.json, use the -root flag with a file or URL reference.
This will enable you to point cosign to a separate TUF root. Use the -pqc-mirror and -pqc-root
flags to configure a PQC TUF repository. Providing only classical flags configures only a classical
repository, and providing only PQC flags configures only a PQC repository.

Initialization fails, leaving the previous configuration in place, if any requested repository
cannot be initialized.

Any updated TUF repository will be written to $HOME/.sigstore/root/.

Trusted keys and certificate used in cosign verification (e.g. verifying Fulcio issued certificates
with Fulcio root CA) are pulled from the trusted metadata.`,
		Example: `cosign initialize --mirror <url>

# initialize root with distributed root keys, using the default mirror.
cosign initialize

# initialize with an out-of-band root key file, using the default mirror.
cosign initialize --root <url>

# initialize with an out-of-band root key file and custom repository mirror.
cosign initialize --mirror <url> --root <url>

# initialize with an out-of-band root key file and custom repository mirror while verifying root checksum.
cosign initialize --mirror <url> --root <url> --root-checksum <sha256>

# initialize with custom classical and PQC repository mirrors.
cosign initialize --mirror <url> --root <url> --pqc-mirror <url> --pqc-root <url>

# initialize with only a custom PQC repository mirror.
cosign initialize --pqc-mirror <url> --pqc-root <url>`,
		PersistentPreRun: options.BindViper,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.Staging {
				return initialize.DoInitializeStaging(cmd.Context())
			}
			classicalSet, pqcSet := o.ClassicalSet(cmd), o.PQCSet(cmd)
			var classical, pqc *initialize.RepoSpec
			if classicalSet {
				classical = &initialize.RepoSpec{Mirror: o.Mirror, Root: o.Root, RootChecksum: o.RootChecksum}
			}
			// No flags, or only the production mirror with its embedded root,
			// initializes the public-instance repositories.
			if !pqcSet && (!classicalSet || initialize.IsDefaultClassical(classical)) {
				return initialize.DoInitializeDefault(cmd.Context())
			}
			if pqcSet {
				if o.PQCMirror == "" {
					return errors.New("--pqc-mirror is required when --pqc-root or --pqc-root-checksum is set")
				}
				pqc = &initialize.RepoSpec{Mirror: o.PQCMirror, Root: o.PQCRoot, RootChecksum: o.PQCRootChecksum}
			}
			return initialize.DoInitializeRepos(cmd.Context(), classical, pqc)
		},
	}

	o.AddFlags(cmd)
	return cmd
}
