## cosign initialize

Initializes SigStore root to retrieve trusted certificate and key targets for verification

### Synopsis

Initializes SigStore root to retrieve trusted certificate and key targets for verification.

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
with Fulcio root CA) are pulled from the trusted metadata.

```
cosign initialize [flags]
```

### Examples

```
cosign initialize --mirror <url>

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
cosign initialize --pqc-mirror <url> --pqc-root <url>
```

### Options

```
  -h, --help[=true|false]          help for initialize
      --mirror string              GCS bucket to a Sigstore TUF repository, or HTTP(S) base URL, or file:/// for local filestore remote (air-gap) (default "https://tuf-repo-cdn.sigstore.dev")
      --pqc-mirror string          HTTP(S) base URL, or file:/// for local filestore remote (air-gap), of a post-quantum (ML-DSA) Sigstore TUF repository
      --pqc-root string            path to trusted initial root of the PQC TUF repository. defaults to embedded root for known PQC mirrors
      --pqc-root-checksum string   checksum of the initial PQC root, required if the PQC root is downloaded via http(s). expects sha256 by default, can be changed to sha512 by providing sha512:<checksum>
      --root string                path to trusted initial root. defaults to embedded root
      --root-checksum string       checksum of the initial root, required if root is downloaded via http(s). expects sha256 by default, can be changed to sha512 by providing sha512:<checksum>
      --staging[=true|false]       use the staging classical and PQC TUF repositories
```

### Options inherited from parent commands

```
      --output-file string     log output to a file
  -t, --timeout duration       timeout for commands (default 3m0s)
  -d, --verbose[=true|false]   log debug output
```

### SEE ALSO

* [cosign](cosign.md)	 - A tool for Container Signing, Verification and Storage in an OCI registry

