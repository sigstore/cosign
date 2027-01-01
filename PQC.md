# Post-quantum signatures

Cosign can sign and verify with ML-DSA, a post-quantum signature algorithm.
This is experimental. The flags and the bundle format may still change, so don't rely on it in production.

To sign with ML-DSA, pass `--experimental-pqc` to `cosign sign`, `sign-blob`, `attest` or `attest-blob`.
The signature is stored in a v2 Sigstore bundle.
Verification accepts both v1 and v2 bundles. Add `--experimental-pqc-only` to reject anything that isn't signed with ML-DSA.

There are three ways to sign:

| | Services used to sign | Needed to verify |
| --- | --- | --- |
| [With a key](#sign-with-a-key) | None, or a timestamp authority | Your public key |
| [With a certificate](#sign-with-a-certificate) | Fulcio and a timestamp authority | The signer's identity and a trusted root |
| [With a transparency log](#sign-with-a-transparency-log) | Rekor v3 | Your public key or the signer's identity, and a trusted root |

The public Sigstore instance doesn't offer ML-DSA services yet, so the last two need services that you or someone else runs.

Only the last one leaves a public record of the signature. Without it, you can't look up what your key or identity has signed.
Verifiers have to accept that by passing `--rekor-threshold=0`.

Hardware tokens (`--sk`) can't be used with `--experimental-pqc`.

The examples below sign an image. The same flags work for blobs and attestations.

## Sign with a key

```shell
cosign generate-key-pair --algorithm mldsa-65
cosign sign --experimental-pqc --no-signing-config --key cosign.key $IMAGE
cosign verify --rekor-threshold=0 --key cosign.pub $IMAGE
```

The algorithm can be `mldsa-44`, `mldsa-65` or `mldsa-87`. If you already have an ML-DSA key, use `cosign import-key-pair` instead.

Signing and verifying this way only contacts the registry.

To record when you signed, replace `--no-signing-config` with a signing config that lists a timestamp authority.
Timestamps are only checked if the verifier asks for them:

```shell
cosign sign --experimental-pqc --signing-config signing-config.json --trusted-root trusted-root.json \
  --key cosign.key $IMAGE
cosign verify --rekor-threshold=0 --timestamp-threshold=1 --trusted-root trusted-root.json \
  --key cosign.pub $IMAGE
```

## Sign with a certificate

Create a signing config that lists your services, and a trusted root with their certificates.
Every certificate in both chains must use ML-DSA.

```shell
cosign signing-config create \
  --fulcio="url=https://fulcio.example.com,api-version=1,start-time=2027-01-01T00:00:00Z,operator=example.com" \
  --oidc-provider="url=https://oidc.example.com,api-version=1,start-time=2027-01-01T00:00:00Z,operator=example.com" \
  --tsa="url=https://tsa.example.com/api/v1/timestamp,api-version=1,start-time=2027-01-01T00:00:00Z,operator=example.com" \
  --tsa-config=ANY \
  --out signing-config.json

cosign trusted-root create \
  --fulcio="url=https://fulcio.example.com,certificate-chain=fulcio.pem" \
  --tsa="url=https://tsa.example.com,certificate-chain=tsa.pem" \
  --out trusted-root.json
```

Then sign, and verify the signer's identity:

```shell
cosign sign --experimental-pqc --signing-config signing-config.json --trusted-root trusted-root.json $IMAGE
cosign verify --rekor-threshold=0 --trusted-root trusted-root.json \
  --certificate-identity=user@example.com --certificate-oidc-issuer=https://oidc.example.com $IMAGE
```

Fulcio's certificates expire after a few minutes, so there must be a timestamp from when the certificate was valid.
Use `--timestamp-threshold` to require more than one.

`cosign sign-blob` can also use a larger key for the certificate, with `--signing-algorithm mldsa-65` or `mldsa-87`.

If you have a certificate for your own key, pass `--key`, `--certificate` and `--certificate-chain` when signing.
The signing config then only needs a timestamp authority.

## Sign with a transparency log

Rekor v3 logs a signature with the public key or the identity that made it, and no certificate is needed.
It only supports ML-DSA-44.

```shell
cosign signing-config create \
  --rekor="url=https://rekor.example.com,api-version=3,start-time=2027-01-01T00:00:00Z,operator=example.com" \
  --rekor-config=ANY \
  --oidc-provider="url=https://oidc.example.com,api-version=1,start-time=2027-01-01T00:00:00Z,operator=example.com" \
  --out signing-config.json

cosign trusted-root create \
  --rekor="url=https://rekor.example.com,public-key=rekor.pub,start-time=2027-01-01T00:00:00Z,origin=rekor.example.com" \
  --out trusted-root.json
```

With a key:

```shell
cosign generate-key-pair --algorithm mldsa-44
cosign sign --experimental-pqc --signing-config signing-config.json --trusted-root trusted-root.json \
  --key cosign.key $IMAGE
cosign verify --trusted-root trusted-root.json --key cosign.pub $IMAGE
```

With your identity:

```shell
cosign sign --experimental-pqc --signing-config signing-config.json --trusted-root trusted-root.json $IMAGE
cosign verify --trusted-root trusted-root.json \
  --certificate-identity=user@example.com --certificate-oidc-issuer=https://oidc.example.com $IMAGE
```

If the signing config lists a log, cosign always uses it. Signing fails if that log isn't Rekor v3.
