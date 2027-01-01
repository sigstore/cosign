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

package cosign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v4/internal/test"
	cbundle "github.com/sigstore/cosign/v4/pkg/cosign/bundle"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/rekor-tiles/v2/pkg/note"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/require"
	formatsLog "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	sumdbNote "golang.org/x/mod/sumdb/note"
)

func mustVal[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type testPQCTrustedMaterial struct {
	root.TrustedMaterial
	extraRekor map[string]*root.TransparencyLog
}

func (m *testPQCTrustedMaterial) RekorLogs() map[string]*root.TransparencyLog {
	out := make(map[string]*root.TransparencyLog, len(m.extraRekor))
	if m.TrustedMaterial != nil {
		maps.Copy(out, m.TrustedMaterial.RekorLogs())
	}
	maps.Copy(out, m.extraRekor)
	return out
}

type testV2BundleOpts struct {
	artifact, dssePayload []byte
	identity, issuer      string
	signerKey             *mldsa.PrivateKey
	logKey                crypto.Signer
}

func buildTestBundleV2(t *testing.T, opts testV2BundleOpts) (*sgbundle.BundleV2, *root.TransparencyLog) {
	t.Helper()
	const origin = "rekor-v3.example.test"
	logSigner := opts.logKey
	if logSigner == nil {
		logSigner = mustVal(mldsa.GenerateKey(mldsa.MLDSA44()))
	}
	var artifactDigest [32]byte
	var payloadPB *bundleV2.Payload
	if len(opts.dssePayload) > 0 {
		const pt = "application/vnd.in-toto+json"
		artifactDigest = sha256.Sum256(dsse.PAE(pt, opts.dssePayload))
		payloadPB = &bundleV2.Payload{PayloadType: pt, Payload: opts.dssePayload}
	} else {
		artifactDigest = sha256.Sum256(opts.artifact)
	}
	msgHash := sha256.Sum256(artifactDigest[:])
	dbl := func(b []byte) [32]byte { h := sha256.Sum256(b); return sha256.Sum256(h[:]) }

	// c2sp.org/idleaf-tlog leaf:
	// 0x01 || Hash(ReceiptType || leaf owner) || Hash(message) || contextHashes || Hash(receipt)
	var leafOwnerHash, receiptDigest [32]byte
	var contextHashes, extraData []byte
	var sigPB *bundleV2.Signature
	if opts.signerKey != nil {
		const receiptTypeMLDSA44 = 0x01
		leafOwnerHash = sha256.Sum256(append([]byte{receiptTypeMLDSA44}, opts.signerKey.PublicKey().Bytes()...))
		leafPrefix := slices.Concat([]byte{0x01}, leafOwnerHash[:], msgHash[:])
		sig := mustVal(opts.signerKey.Sign(rand.Reader, slices.Concat([]byte("c2sp.org/idleaf-tlog\x00"), leafPrefix), crypto.Hash(0)))
		receiptDigest = sha256.Sum256(sig)
		sigPB = &bundleV2.Signature{Signature: sig}
	} else {
		const receiptTypeNull = 0x00
		extraData = []byte("identity:" + opts.identity + "\nissuer:" + opts.issuer)
		leafOwnerHash = sha256.Sum256(append([]byte{receiptTypeNull}, opts.issuer...))
		// NULL receipt: Hash(receipt) is SHA-256 of the empty string.
		receiptDigest = sha256.Sum256(nil)
		ik2, iv2 := dbl([]byte("identity")), dbl([]byte(opts.identity))
		issk2, issv2 := dbl([]byte("issuer")), dbl([]byte(opts.issuer))
		if bytes.Compare(ik2[:], issk2[:]) < 0 {
			contextHashes = slices.Concat(ik2[:], iv2[:], issk2[:], issv2[:])
		} else {
			contextHashes = slices.Concat(issk2[:], issv2[:], ik2[:], iv2[:])
		}
	}
	leaf := slices.Concat([]byte{0x01}, leafOwnerHash[:], msgHash[:], contextHashes, receiptDigest[:])
	cp := formatsLog.Checkpoint{Origin: origin, Size: 1, Hash: rfc6962.DefaultHasher.HashLeaf(leaf)}
	ns := mustVal(note.NewNoteSigner(context.Background(), origin, mustVal(signature.LoadDefaultSigner(logSigner))))
	signedNote := mustVal(sumdbNote.Sign(&sumdbNote.Note{Text: string(cp.Marshal())}, ns))
	b2 := mustVal(sgbundle.NewBundleV2(&bundleV2.Bundle{
		MediaType: cbundle.BundleV20MediaType, Payload: payloadPB,
		VerificationMaterial: &bundleV2.VerificationMaterial{Content: &bundleV2.VerificationMaterial_TransparencyLogProof{
			TransparencyLogProof: &bundleV2.TransparencyLogProof{Proof: (&proof.TLogProof{Checkpoint: signedNote, ExtraData: extraData}).Marshal(), Signature: sigPB},
		}},
	}))
	logID := sha256.Sum256(mustVal(x509.MarshalPKIXPublicKey(logSigner.Public())))
	return b2, &root.TransparencyLog{BaseURL: "https://" + origin, ID: logID[:], PublicKey: logSigner.Public(), ValidityPeriodStart: time.Now().Add(-time.Hour), ValidityPeriodEnd: time.Now().Add(time.Hour)}
}

func TestVerifyV1AndV2IsolationMatrix(t *testing.T) {
	artifact := []byte("pqc-artifact-payload")
	digest := sha256.Sum256(artifact)
	stmt := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"img","digest":{"sha256":"%s"}}],"predicateType":"https://example.com/pqc","predicate":{}}`, hex.EncodeToString(digest[:]))
	const subject, issuer = "alice@example.com", "https://accounts.example.com"
	ids := []Identity{{Issuer: issuer, Subject: subject}}

	vs := mustVal(ca.NewVirtualSigstore())
	v1Blob := mustVal(vs.Sign(subject, issuer, artifact))
	rootCert, rootKey, err := test.GenerateRootCa()
	require.NoError(t, err)
	ecdsaLeaf, ecdsaLeafKey, err := test.GenerateLeafCert(subject, issuer, rootCert, rootKey)
	require.NoError(t, err)
	mldsa44Key := mustVal(mldsa.GenerateKey(mldsa.MLDSA44()))
	mldsa44V := mustVal(signature.LoadDefaultVerifier(mldsa44Key.Public()))
	mldsa65V := mustVal(signature.LoadDefaultVerifier(mustVal(mldsa.GenerateKey(mldsa.MLDSA65())).Public()))
	ecdsaKey := mustVal(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ecdsaV := mustVal(signature.LoadECDSAVerifier(&ecdsaKey.PublicKey, crypto.SHA256))
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	mkCert := func(pub crypto.PublicKey, parent *x509.Certificate, pKey crypto.Signer) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: parent == nil, BasicConstraintsValid: true}
		if parent == nil {
			parent = tmpl
		}
		return mustVal(x509.ParseCertificate(mustVal(x509.CreateCertificate(rand.Reader, tmpl, parent, pub, pKey))))
	}
	mldsaCert := mkCert(mldsa44Key.Public(), rootCert, rootKey)
	ecdsaByMLDSA := mkCert(&ecdsaLeafKey.PublicKey, mkCert(mldsa44Key.Public(), nil, mldsa44Key), mldsa44Key)
	msgSig := &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
		MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:]}, Signature: []byte("sig"),
	}}
	mkV1Cert := func(c *x509.Certificate) *sgbundle.Bundle {
		return mustVal(sgbundle.NewBundle(&protobundle.Bundle{MediaType: cbundle.BundleV03MediaType, Content: msgSig,
			VerificationMaterial: &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: c.Raw}}}}))
	}
	v1MLDSAChain := mustVal(sgbundle.NewBundle(&protobundle.Bundle{MediaType: cbundle.BundleV03MediaType, Content: msgSig,
		VerificationMaterial: &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_X509CertificateChain{
			X509CertificateChain: &protocommon.X509CertificateChain{Certificates: []*protocommon.X509Certificate{{RawBytes: ecdsaLeaf.Raw}, {RawBytes: mldsaCert.Raw}}},
		}}}, sgbundle.AllowCertificateChain()))

	var typedNilV1 *sgbundle.Bundle
	var typedNilSV *signature.ECDSAVerifier
	var typedNilTM *root.TrustedRoot
	errPQCLoad := errors.New("PQC TUF repository unavailable")
	artOpt := func() verify.ArtifactPolicyOption { return verify.WithArtifact(bytes.NewReader(artifact)) }
	dgstOpt := func() verify.ArtifactPolicyOption { return verify.WithArtifactDigest("sha256", digest[:]) }
	for _, tc := range []struct {
		name    string
		co      *CheckOpts
		policy  verify.ArtifactPolicyOption
		entity  verify.SignedEntity
		wantErr string
	}{
		{"v1 nil CheckOpts", nil, artOpt(), v1Blob, "check options must not be nil"},
		{"v1 typed-nil bundle", &CheckOpts{TrustedMaterial: vs}, artOpt(), typedNilV1, "bundle must not be nil"},
		{"v1 nil policy", &CheckOpts{TrustedMaterial: vs}, nil, v1Blob, "artifact policy option must not be nil"},
		{"v1 typed-nil SV+TM", &CheckOpts{SigVerifier: typedNilSV, TrustedMaterial: typedNilTM}, artOpt(), v1Blob, "trusted root is required"},
		{"v1 classical rejected PQCOnly", &CheckOpts{PQCOnly: true, Identities: ids, IgnoreSCT: true, UseSignedTimestamps: true, TrustedMaterial: vs}, artOpt(), v1Blob, "--experimental-pqc-only"},
		{"v1 rejects ML-DSA key", &CheckOpts{SigVerifier: mldsa44V, IgnoreTlog: true, TrustedMaterial: vs}, artOpt(), v1Blob, "ML-DSA public keys are not supported for v1 bundles"},
		{"v1 rejects ML-DSA leaf cert", &CheckOpts{Identities: ids, IgnoreSCT: true, IgnoreTlog: true, TrustedMaterial: vs}, artOpt(), mkV1Cert(mldsaCert), "ML-DSA certificates are not supported for v1 bundles"},
		{"v1 rejects ML-DSA-signed cert", &CheckOpts{Identities: ids, IgnoreSCT: true, IgnoreTlog: true, TrustedMaterial: vs}, artOpt(), mkV1Cert(ecdsaByMLDSA), "ML-DSA certificates are not supported for v1 bundles"},
		{"v1 rejects ML-DSA chain cert", &CheckOpts{Identities: ids, IgnoreSCT: true, IgnoreTlog: true, AllowCertificateChain: true, TrustedMaterial: vs}, artOpt(), v1MLDSAChain, "ML-DSA certificates are not supported for v1 bundles"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyNewBundle(context.Background(), tc.co, tc.policy, tc.entity)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	oidcPlain, oidcLog := buildTestBundleV2(t, testV2BundleOpts{artifact: artifact, identity: subject, issuer: issuer})
	oidcDSSE, oidcDSSELog := buildTestBundleV2(t, testV2BundleOpts{dssePayload: stmt, identity: subject, issuer: issuer})
	keyPlain, keyLog := buildTestBundleV2(t, testV2BundleOpts{artifact: artifact, signerKey: mldsa44Key})
	keyDSSE, keyDSSELog := buildTestBundleV2(t, testV2BundleOpts{dssePayload: stmt, signerKey: mldsa44Key})
	ecdsaLogB, ecdsaLog := buildTestBundleV2(t, testV2BundleOpts{artifact: artifact, identity: subject, issuer: issuer, logKey: ecdsaKey})
	edLogB, edLog := buildTestBundleV2(t, testV2BundleOpts{artifact: artifact, identity: subject, issuer: issuer, logKey: ed25519Key})
	rawKeyV2 := mustVal(sgbundle.NewBundleV2(&bundleV2.Bundle{MediaType: cbundle.BundleV20MediaType, VerificationMaterial: &bundleV2.VerificationMaterial{Content: &bundleV2.VerificationMaterial_PublicKey{PublicKey: &bundleV2.PublicKey{Signature: &bundleV2.Signature{Signature: []byte("sig")}}}}}))
	certV2 := mustVal(sgbundle.NewBundleV2(&bundleV2.Bundle{MediaType: cbundle.BundleV20MediaType, VerificationMaterial: &bundleV2.VerificationMaterial{Content: &bundleV2.VerificationMaterial_Certificate{Certificate: &bundleV2.Certificate{Certificate: &protocommon.X509Certificate{RawBytes: []byte("d")}, Signature: &bundleV2.Signature{Signature: []byte("s")}, Timestamps: &bundleV2.TimestampVerificationData{Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: []byte("t")}}}}}}}))

	tmFor := func(tl *root.TransparencyLog) root.TrustedMaterial {
		return &testPQCTrustedMaterial{TrustedMaterial: &root.BaseTrustedMaterial{}, extraRekor: map[string]*root.TransparencyLog{"rekor-v3": tl}}
	}
	var typedNilB *sgbundle.BundleV2
	for _, tc := range []struct {
		name    string
		co      *CheckOpts
		policy  verify.ArtifactPolicyOption
		entity  verify.VerifiableEntity
		wantErr string
		wantIs  error
	}{
		{"v2 OIDC plain default", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "", nil},
		{"v2 OIDC plain PQCOnly", &CheckOpts{PQCOnly: true, Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, dgstOpt(), oidcPlain, "", nil},
		{"v2 OIDC DSSE", &CheckOpts{PQCOnly: true, Identities: ids, PQCTrustedMaterial: tmFor(oidcDSSELog)}, dgstOpt(), oidcDSSE, "", nil},
		{"v2 ML-DSA-44 key plain", &CheckOpts{PQCOnly: true, SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "", nil},
		{"v2 ML-DSA-44 key DSSE", &CheckOpts{SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(keyDSSELog)}, dgstOpt(), keyDSSE, "", nil},
		{"v2 OIDC wrong subject", &CheckOpts{Identities: []Identity{{Issuer: issuer, Subject: "bob@example.com"}}, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "failed to verify identity", nil},
		{"v2 OIDC with key", &CheckOpts{SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "expected key signature", nil},
		{"v2 key with identity", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "signed with a public key", nil},
		{"v2 key tampered", &CheckOpts{SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(keyLog)}, verify.WithArtifact(bytes.NewReader([]byte("tampered"))), keyPlain, "artifact signature verification failed", nil},
		{"v2 rejects ECDSA key", &CheckOpts{SigVerifier: ecdsaV, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "requires an ML-DSA public key", nil},
		{"v2 rejects ML-DSA-65 key", &CheckOpts{SigVerifier: mldsa65V, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "only supports ML-DSA-44", ErrUnsupportedMLDSAParameters},
		{"v2 rejects ECDSA log", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(ecdsaLog)}, artOpt(), ecdsaLogB, "failed to verify checkpoint", nil},
		{"v2 rejects Ed25519 log", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(edLog)}, artOpt(), edLogB, "ML-DSA-44", nil},
		{"v2 identity with IgnoreTlog", &CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "", nil},
		{"v2 key with IgnoreTlog", &CheckOpts{IgnoreTlog: true, SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "", nil},
		{"v2 verifies the log proof with IgnoreTlog", &CheckOpts{IgnoreTlog: true, SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), keyPlain, "failed to verify checkpoint", nil},
		{"v2 log proof with IgnoreTlog rejects nil TM", &CheckOpts{IgnoreTlog: true, SigVerifier: mldsa44V}, artOpt(), keyPlain, "a PQC trusted root is required", nil},
		{"v2 rejects UseSignedTimestamps", &CheckOpts{UseSignedTimestamps: true, Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "signed timestamps are not supported", nil},
		{"v2 rejects TimestampThreshold", &CheckOpts{TimestampThreshold: 1, Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "signed timestamps are not supported", nil},
		{"v2 rejects RekorThreshold above 1", &CheckOpts{RekorThreshold: 2, Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "threshold greater than 1 is not supported", nil},
		{"v2 rejects typed-nil ML-DSA key", &CheckOpts{SigVerifier: stubPubVerifier{pub: (*mldsa.PublicKey)(nil)}, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "invalid ML-DSA public key", nil},
		{"v2 rejects zero-value ML-DSA key", &CheckOpts{SigVerifier: stubPubVerifier{pub: &mldsa.PublicKey{}}, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "invalid ML-DSA public key", nil},
		{"v2 rejects nil TM", &CheckOpts{Identities: ids}, artOpt(), oidcPlain, "trusted root is required", nil},
		{"v2 rejects typed-nil TM", &CheckOpts{Identities: ids, TrustedMaterial: typedNilTM}, artOpt(), oidcPlain, "trusted root is required", nil},
		{"v2 uses PQCTrustedMaterial over TrustedMaterial", &CheckOpts{Identities: ids, TrustedMaterial: tmFor(ecdsaLog), PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "", nil},
		{"v2 uses PQCTrustedMaterial alone", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "", nil},
		{"v2 does not fall back to TrustedMaterial when PQCTrustedMaterial is set", &CheckOpts{Identities: ids, TrustedMaterial: tmFor(oidcLog), PQCTrustedMaterial: tmFor(ecdsaLog)}, artOpt(), oidcPlain, "failed to verify", nil},
		{"v2 does not fall back to classical TrustedMaterial", &CheckOpts{Identities: ids, TrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "a PQC trusted root is required", nil},
		{"v2 reports PQC trusted root load error instead of falling back", &CheckOpts{Identities: ids, TrustedMaterial: tmFor(oidcLog), PQCTrustedMaterialErr: errPQCLoad}, artOpt(), oidcPlain, "a PQC trusted root is required", errPQCLoad},
		{"v2 rejects key+identities", &CheckOpts{SigVerifier: mldsa44V, Identities: ids, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), keyPlain, "cannot specify both", nil},
		{"v2 rejects empty policy", &CheckOpts{PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), oidcPlain, "either a public key verifier or an expected identity is required", nil},
		{"v2 rejects unlogged key bundle", &CheckOpts{SigVerifier: mldsa44V, PQCTrustedMaterial: tmFor(keyLog)}, artOpt(), rawKeyV2, "does not contain a transparency log proof", nil},
		{"v2 rejects unlogged certificate bundle", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), certV2, "does not contain a transparency log proof", nil},
		{"v2 rejects nil CheckOpts", nil, artOpt(), oidcPlain, "check options must not be nil", nil},
		{"v2 rejects typed-nil bundle", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, artOpt(), typedNilB, "bundle must not be nil", nil},
		{"v2 rejects nil policy", &CheckOpts{Identities: ids, PQCTrustedMaterial: tmFor(oidcLog)}, nil, oidcPlain, "artifact policy option must not be nil", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyBundleV2(context.Background(), tc.co, tc.policy, tc.entity)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				if tc.wantIs != nil {
					require.ErrorIs(t, err, tc.wantIs)
				}
				return
			}
			require.NoError(t, err)
			require.True(t, res != nil && res.Verified)
		})
	}
}

func TestVerifyBundleV2_ManagedKeyWithoutLog(t *testing.T) {
	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)
	hash := &v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(digest[:])}
	stmt := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"img","digest":{"sha256":%q}}],"predicateType":"https://example.com/pqc","predicate":{}}`, hash.Hex)

	tsa1, tsa2 := test.StartMLDSATimestampAuthority(t), test.StartMLDSATimestampAuthority(t)
	trustedRoot := func(tsas ...root.TimestampingAuthority) *root.TrustedRoot {
		return mustVal(root.NewTrustedRoot(root.TrustedRootMediaType01, nil, nil, tsas, nil))
	}
	trustBoth, trustFirst := trustedRoot(tsa1, tsa2), trustedRoot(tsa1)
	signKey := func(t *testing.T, keypair sign.Keypair, content sign.Content, tsaURLs ...string) *sgbundle.BundleV2 {
		t.Helper()
		bundleBytes, err := cbundle.SignKeyData(t.Context(), content, keypair, test.NewUnloggedSigningConfig(t, tsaURLs...), nil, cbundle.SignOptions{})
		require.NoError(t, err)
		b := &sgbundle.BundleV2{}
		require.NoError(t, b.UnmarshalJSON(bundleBytes))
		return b
	}
	blob := func() sign.Content { return &sign.PlainData{DataReader: bytes.NewReader(artifact)} }
	attestation := func() sign.Content {
		return &sign.DSSEData{Data: stmt, PayloadType: "application/vnd.in-toto+json"}
	}

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			keypair := mustVal(sign.NewMLDSAKeypair(sign.WithMLDSAParameters(params)))
			co := &CheckOpts{PQCOnly: true, IgnoreTlog: true, SigVerifier: mustVal(signature.LoadDefaultVerifier(keypair.GetPublicKey()))}

			res, err := VerifyBundleV2(t.Context(), co, verify.WithArtifact(bytes.NewReader(artifact)), signKey(t, keypair, blob()))
			require.NoError(t, err)
			require.True(t, res.Verified)
			require.Empty(t, res.Timestamps)

			attestations, verified, err := verifyImageAttestationsSigstoreBundles(t.Context(), []*cbundle.LoadedBundle{{V2: signKey(t, keypair, attestation())}}, hash, co)
			require.NoError(t, err)
			require.True(t, verified)
			require.Len(t, attestations, 1)
		})
	}

	keypair := mustVal(sign.NewMLDSAKeypair())
	verifier := mustVal(signature.LoadDefaultVerifier(keypair.GetPublicKey()))
	otherKey := mustVal(signature.LoadDefaultVerifier(mustVal(sign.NewMLDSAKeypair()).GetPublicKey()))
	ecdsaKey := mustVal(signature.LoadDefaultVerifier(mustVal(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)).Public()))
	noTimestamp := signKey(t, keypair, blob())
	timestamped := signKey(t, keypair, blob(), tsa1.URI, tsa2.URI)
	errLoad := errors.New("PQC TUF repository unavailable")

	for _, tc := range []struct {
		name           string
		co             CheckOpts
		artifact       []byte
		bundle         *sgbundle.BundleV2
		wantTimestamps int
		wantErr        string
	}{
		{"one timestamp", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, TimestampThreshold: 1, PQCTrustedMaterial: trustFirst}, artifact, timestamped, 1, ""},
		{"two timestamps", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, TimestampThreshold: 2, PQCTrustedMaterial: trustBoth}, artifact, timestamped, 2, ""},
		{"timestamps not checked by default", CheckOpts{IgnoreTlog: true, SigVerifier: verifier}, artifact, timestamped, 0, ""},
		{"timestamp threshold not met", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, TimestampThreshold: 2, PQCTrustedMaterial: trustFirst}, artifact, timestamped, 0, "threshold not met"},
		{"no timestamp", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, UseSignedTimestamps: true, PQCTrustedMaterial: trustFirst}, artifact, noTimestamp, 0, "threshold not met"},
		{"timestamp without trusted root", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, TimestampThreshold: 1, TrustedMaterial: trustFirst}, artifact, timestamped, 0, "a PQC trusted root is required"},
		{"timestamp with trusted root load error", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, TimestampThreshold: 1, PQCTrustedMaterialErr: errLoad}, artifact, timestamped, 0, errLoad.Error()},
		{"log required", CheckOpts{SigVerifier: verifier, PQCTrustedMaterial: trustFirst}, artifact, noTimestamp, 0, "--rekor-threshold=0"},
		{"log required with timestamps", CheckOpts{SigVerifier: verifier, TimestampThreshold: 1, PQCTrustedMaterial: trustFirst}, artifact, timestamped, 0, "--rekor-threshold=0"},
		{"wrong key", CheckOpts{IgnoreTlog: true, SigVerifier: otherKey}, artifact, noTimestamp, 0, "no matching trusted public key"},
		{"ECDSA key", CheckOpts{IgnoreTlog: true, SigVerifier: ecdsaKey}, artifact, noTimestamp, 0, "requires an ML-DSA public key"},
		{"wrong artifact", CheckOpts{IgnoreTlog: true, SigVerifier: verifier}, []byte("other"), noTimestamp, 0, "no matching trusted public key"},
		{"identity", CheckOpts{IgnoreTlog: true, Identities: []Identity{{Issuer: "https://issuer.example.com", Subject: "a@example.com"}}, PQCTrustedMaterial: trustFirst}, artifact, noTimestamp, 0, "signed with a public key"},
		{"key and identity", CheckOpts{IgnoreTlog: true, SigVerifier: verifier, Identities: []Identity{{Issuer: "https://issuer.example.com", Subject: "a@example.com"}}}, artifact, noTimestamp, 0, "cannot specify both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyBundleV2(t.Context(), &tc.co, verify.WithArtifact(bytes.NewReader(tc.artifact)), tc.bundle)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.True(t, res.Verified)
			require.Len(t, res.Timestamps, tc.wantTimestamps)
		})
	}
}

func TestVerifyBundleV2_CertificateWithoutLog(t *testing.T) {
	artifact := []byte("artifact")
	digest := sha256.Sum256(artifact)
	hash := &v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(digest[:])}
	stmt := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"img","digest":{"sha256":%q}}],"predicateType":"https://example.com/pqc","predicate":{}}`, hash.Hex)

	ca := test.StartMLDSACertificateAuthority(t)
	tsa1, tsa2 := test.StartMLDSATimestampAuthority(t), test.StartMLDSATimestampAuthority(t)
	trustedRoot := func(ca *test.MLDSACertificateAuthority, tsas ...root.TimestampingAuthority) *root.TrustedRoot {
		return mustVal(root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{&ca.FulcioCertificateAuthority}, nil, tsas, nil))
	}
	trustBoth, trustFirst := trustedRoot(ca, tsa1, tsa2), trustedRoot(ca, tsa1)
	signPKI := func(t *testing.T, content sign.Content, tsaURLs ...string) *sgbundle.BundleV2 {
		t.Helper()
		keypair, err := sign.NewMLDSAKeypair()
		require.NoError(t, err)
		// GitHub workflow repository
		leaf, err := ca.Issue(keypair.GetPublicKey(), pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 5}, Value: []byte("sigstore/cosign")})
		require.NoError(t, err)
		leafPEM, err := cryptoutils.MarshalCertificateToPEM(leaf)
		require.NoError(t, err)
		bundleBytes, err := cbundle.SignPKIData(t.Context(), content, keypair, "", leafPEM, nil, test.NewUnloggedSigningConfig(t, tsaURLs...), nil, cbundle.SignOptions{})
		require.NoError(t, err)
		b := &sgbundle.BundleV2{}
		require.NoError(t, b.UnmarshalJSON(bundleBytes))
		return b
	}
	oneTimestamp := signPKI(t, &sign.PlainData{DataReader: bytes.NewReader(artifact)}, tsa1.URI)
	twoTimestamps := signPKI(t, &sign.PlainData{DataReader: bytes.NewReader(artifact)}, tsa1.URI, tsa2.URI)
	attestation := signPKI(t, &sign.DSSEData{Data: stmt, PayloadType: "application/vnd.in-toto+json"}, tsa1.URI)
	ids := []Identity{{Issuer: test.PQCIssuer, Subject: test.PQCIdentity}}

	for _, tc := range []struct {
		name           string
		co             CheckOpts
		artifact       []byte
		bundle         *sgbundle.BundleV2
		wantTimestamps int
		wantErr        string
	}{
		{"one timestamp", CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 1, ""},
		{"two timestamps", CheckOpts{IgnoreTlog: true, TimestampThreshold: 2, Identities: ids, PQCTrustedMaterial: trustBoth}, artifact, twoTimestamps, 2, ""},
		{"attestation", CheckOpts{PQCOnly: true, IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, attestation, 1, ""},
		{"GitHub workflow repository", CheckOpts{IgnoreTlog: true, CertGithubWorkflowRepository: "sigstore/cosign", Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 1, ""},
		{"wrong GitHub workflow repository", CheckOpts{IgnoreTlog: true, CertGithubWorkflowRepository: "sigstore/rekor", Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "failed to verify certificate identity"},
		{"wrong subject", CheckOpts{IgnoreTlog: true, Identities: []Identity{{Issuer: test.PQCIssuer, Subject: "bar@example.com"}}, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "failed to verify certificate identity"},
		{"wrong issuer", CheckOpts{IgnoreTlog: true, Identities: []Identity{{Issuer: "https://other.example.com", Subject: test.PQCIdentity}}, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "failed to verify certificate identity"},
		{"wrong artifact", CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustFirst}, []byte("other"), oneTimestamp, 0, "failed to verify signature"},
		{"timestamp threshold not met", CheckOpts{IgnoreTlog: true, TimestampThreshold: 2, Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, twoTimestamps, 0, "threshold not met"},
		{"untrusted timestamp authority", CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustedRoot(ca, tsa2)}, artifact, oneTimestamp, 0, "threshold not met"},
		{"untrusted certificate authority", CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustedRoot(test.StartMLDSACertificateAuthority(t), tsa1)}, artifact, oneTimestamp, 0, "failed to verify leaf certificate"},
		{"log required", CheckOpts{Identities: ids, PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "--rekor-threshold=0"},
		{"no PQC trusted root", CheckOpts{IgnoreTlog: true, Identities: ids, TrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "a PQC trusted root is required"},
		{"public key", CheckOpts{IgnoreTlog: true, SigVerifier: mustVal(signature.LoadDefaultVerifier(mustVal(sign.NewMLDSAKeypair()).GetPublicKey())), PQCTrustedMaterial: trustFirst}, artifact, oneTimestamp, 0, "signed with a certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyBundleV2(t.Context(), &tc.co, verify.WithArtifact(bytes.NewReader(tc.artifact)), tc.bundle)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.True(t, res.Verified)
			require.Equal(t, test.PQCIdentity, res.Certificate.SubjectAlternativeName)
			require.Len(t, res.Timestamps, tc.wantTimestamps)
		})
	}

	attestations, verified, err := verifyImageAttestationsSigstoreBundles(t.Context(), []*cbundle.LoadedBundle{{V2: attestation}}, hash, &CheckOpts{IgnoreTlog: true, Identities: ids, PQCTrustedMaterial: trustFirst})
	require.NoError(t, err)
	require.True(t, verified)
	require.Len(t, attestations, 1)
}

type stubPubVerifier struct {
	signature.Verifier
	pub crypto.PublicKey
}

func (s stubPubVerifier) PublicKey(...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return s.pub, nil
}
