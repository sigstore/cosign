## cosign sign-blob

Sign the supplied blob, outputting the signature bundle to a file

```
cosign sign-blob [flags]
```

### Examples

```
  cosign sign-blob [--key <key path>|<kms uri>] --bundle <bundle.json> <blob>

  # sign a blob keylessly
  cosign sign-blob --bundle <bundle.json> <FILE>

  # sign a blob with a local key pair file
  cosign sign-blob --key cosign.key --bundle <bundle.json> <FILE>

  # sign a blob with a key stored in an environment variable
  cosign sign-blob --key env://[ENV_VAR] --bundle <bundle.json> <FILE>

  # sign a blob with a key pair stored in Azure Key Vault
  cosign sign-blob --key azurekms://[VAULT_NAME][VAULT_URI]/[KEY] --bundle <bundle.json> <FILE>

  # sign a blob with a key pair stored in AWS KMS
  cosign sign-blob --key awskms://[ENDPOINT]/[ID/ALIAS/ARN] --bundle <bundle.json> <FILE>

  # sign a blob with a key pair stored in Google Cloud KMS
  cosign sign-blob --key gcpkms://projects/[PROJECT]/locations/global/keyRings/[KEYRING]/cryptoKeys/[KEY] --bundle <bundle.json> <FILE>

  # sign a blob with a key pair stored in Hashicorp Vault
  cosign sign-blob --key hashivault://[KEY] --bundle <bundle.json> <FILE>
```

### Options

```
      --bundle string                                 write everything required to verify the blob to a FILE
      --certificate string                            path to the X.509 certificate for signing attestation
      --certificate-chain string                      path to a list of CA X.509 certificates in PEM format which will be needed when building the certificate chain for the signed attestation. Must start with the parent intermediate CA certificate of the signing certificate and end with the root certificate.
      --experimental-pqc[=true|false]                 EXPERIMENTAL: sign using post-quantum cryptography (ML-DSA) and produce a Bundle v2. The signature is logged if the signing config lists a transparency log, which must be Rekor v3. Otherwise, it's signed with --key, or a certificate from Fulcio if there is no key. WARNING: PQC signing and Bundle v2 are experimental and subject to breaking changes; do not use for production workloads
      --fulcio-auth-flow string                       fulcio interactive oauth2 flow to use for certificate from fulcio. Defaults to determining the flow based on the runtime environment. (options) normal|device|token|client_credentials
  -h, --help[=true|false]                             help for sign-blob
      --identity-token string                         identity token to use for certificate from fulcio. the token or a path to a file containing the token is accepted.
      --key string                                    path to the private key file, KMS URI or Kubernetes Secret
      --no-signing-config[=true|false]                do not use a signing config or connect to any Sigstore services
      --oidc-client-id string                         OIDC client ID for application (default "sigstore")
      --oidc-client-secret-file string                Path to file containing OIDC client secret for application
      --oidc-disable-ambient-providers[=true|false]   Disable ambient OIDC providers. When true, ambient credentials will not be read
      --oidc-provider string                          Specify the provider to get the OIDC token from (Optional). If unset, all options will be tried. Options include: [spiffe, google, github-actions, filesystem, buildkite-agent]
      --oidc-redirect-url string                      OIDC redirect URL (Optional). The default oidc-redirect-url is 'http://localhost:0/auth/callback'.
      --signing-algorithm string                      signing algorithm to use for signing/hashing (allowed ecdsa-sha2-256-nistp256, ecdsa-sha2-384-nistp384, ecdsa-sha2-512-nistp521, rsa-sign-pkcs1-2048-sha256, rsa-sign-pkcs1-3072-sha256, rsa-sign-pkcs1-4096-sha256). With --experimental-pqc and a certificate from Fulcio, allowed mldsa-44, mldsa-65, mldsa-87 (default mldsa-44) (default "ecdsa-sha2-256-nistp256")
      --signing-config string                         path to a signing config file
      --sk[=true|false]                               whether to use a hardware security key
      --slot string                                   security key slot to use for generated key (default: signature) (authentication|signature|card-authentication|key-management)
      --timestamp-client-cacert string                path to the X.509 CA certificate file in PEM format to be used for the connection to the TSA Server
      --timestamp-client-cert string                  path to the X.509 certificate file in PEM format to be used for the connection to the TSA Server
      --timestamp-client-key string                   path to the X.509 private key file in PEM format to be used, together with the 'timestamp-client-cert' value, for the connection to the TSA Server
      --timestamp-server-name string                  SAN name to use as the 'ServerName' tls.Config field to verify the mTLS connection to the TSA Server
      --trusted-root string                           optional path to a TrustedRoot JSON file to verify a signature after signing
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

