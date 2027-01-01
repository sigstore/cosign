## cosign attest-blob

Attest the supplied blob

```
cosign attest-blob [flags]
```

### Examples

```
  cosign attest-blob [--key <key path>|<kms uri>] [--predicate <path>] [--yes] --bundle <bundle.json> <BLOB uri>

  # attach an attestation to a blob using keyless signing and write the bundle to a file
  cosign attest-blob --predicate <FILE> --type <TYPE> --bundle <bundle.json> <BLOB>

  # attach an attestation to a blob with a local key pair file and write the bundle to a file
  cosign attest-blob --predicate <FILE> --type <TYPE> --key cosign.key --bundle <bundle.json> <BLOB>

  # attach an attestation to a blob with a key pair stored in Azure Key Vault
  cosign attest-blob --predicate <FILE> --type <TYPE> --key azurekms://[VAULT_NAME][VAULT_URI]/[KEY] --bundle <bundle.json> <BLOB>

  # attach an attestation to a blob with a key pair stored in AWS KMS
  cosign attest-blob --predicate <FILE> --type <TYPE> --key awskms://[ENDPOINT]/[ID/ALIAS/ARN] --bundle <bundle.json> <BLOB>

  # attach an attestation to a blob with a key pair stored in Google Cloud KMS
  cosign attest-blob --predicate <FILE> --type <TYPE> --key gcpkms://projects/[PROJECT]/locations/global/keyRings/[KEYRING]/cryptoKeys/[KEY]/versions/[VERSION] --bundle <bundle.json> <BLOB>

  # attach an attestation to a blob with a key pair stored in Hashicorp Vault
  cosign attest-blob --predicate <FILE> --type <TYPE> --key hashivault://[KEY] --bundle <bundle.json> <BLOB>

  # supply attestation via stdin
  echo <PAYLOAD> | cosign attest-blob --predicate - --bundle <bundle.json> --yes
```

### Options

```
      --bundle string                                 write everything required to verify the blob to a FILE
      --certificate string                            path to the X.509 certificate for signing attestation
      --certificate-chain string                      path to a list of CA X.509 certificates in PEM format which will be needed when building the certificate chain for the signed attestation. Must start with the parent intermediate CA certificate of the signing certificate and end with the root certificate.
      --experimental-pqc[=true|false]                 EXPERIMENTAL: sign using post-quantum cryptography (ML-DSA) and produce a Bundle v2. The signature is logged if the signing config lists a transparency log, which must be Rekor v3. Otherwise, it's signed with --key, or a certificate from Fulcio if there is no key. WARNING: PQC signing and Bundle v2 are experimental and subject to breaking changes; do not use for production workloads
      --fulcio-auth-flow string                       fulcio interactive oauth2 flow to use for certificate from fulcio. Defaults to determining the flow based on the runtime environment. (options) normal|device|token|client_credentials
      --hash string                                   hash of blob in hexadecimal (base16). Used if you want to sign an artifact stored elsewhere and have the hash
  -h, --help[=true|false]                             help for attest-blob
      --identity-token string                         identity token to use for certificate from fulcio. the token or a path to a file containing the token is accepted.
      --key string                                    path to the private key file, KMS URI or Kubernetes Secret
      --no-signing-config[=true|false]                do not use a signing config or connect to any Sigstore services
      --oidc-client-id string                         OIDC client ID for application (default "sigstore")
      --oidc-client-secret-file string                Path to file containing OIDC client secret for application
      --oidc-disable-ambient-providers[=true|false]   Disable ambient OIDC providers. When true, ambient credentials will not be read
      --oidc-provider string                          Specify the provider to get the OIDC token from (Optional). If unset, all options will be tried. Options include: [spiffe, google, github-actions, filesystem, buildkite-agent]
      --oidc-redirect-url string                      OIDC redirect URL (Optional). The default oidc-redirect-url is 'http://localhost:0/auth/callback'.
      --predicate string                              path to the predicate file.
      --signing-config string                         path to a signing config file
      --sk[=true|false]                               whether to use a hardware security key
      --slot string                                   security key slot to use for generated key (default: signature) (authentication|signature|card-authentication|key-management)
      --statement string                              path to the statement file.
      --timestamp-client-cacert string                path to the X.509 CA certificate file in PEM format to be used for the connection to the TSA Server
      --timestamp-client-cert string                  path to the X.509 certificate file in PEM format to be used for the connection to the TSA Server
      --timestamp-client-key string                   path to the X.509 private key file in PEM format to be used, together with the 'timestamp-client-cert' value, for the connection to the TSA Server
      --timestamp-server-name string                  SAN name to use as the 'ServerName' tls.Config field to verify the mTLS connection to the TSA Server
      --trusted-root string                           optional path to a TrustedRoot JSON file to verify a signature after signing
      --type string                                   specify a predicate type (slsaprovenance|slsaprovenance02|slsaprovenance1|link|spdx|spdxjson|cyclonedx|vuln|openvex|custom) or an URI (default "custom")
  -y, --yes[=true|false]                              skip confirmation prompts for non-destructive operations
```

### Options inherited from parent commands

```
      --output-file string     log output to a file
  -t, --timeout duration       timeout for commands (default 3m0s)
  -d, --verbose[=true|false]   log debug output
```

### SEE ALSO

* [cosign](cosign.md)	 - A tool for Container Signing, Verification and Storage in an OCI registry

