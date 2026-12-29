// Copyright 2024 The Sigstore Authors.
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

package sign

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v4/cmd/cosign/cli/signcommon"
	"github.com/sigstore/cosign/v4/internal/test"
	"github.com/sigstore/cosign/v4/pkg/cosign"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestSignBlobCmd(t *testing.T) {
	td := t.TempDir()
	bundlePath := filepath.Join(td, "bundle.sigstore.json")

	keys, _ := cosign.GenerateKeyPair(nil)
	keyRef := writeFile(t, td, string(keys.PrivateBytes), "key.pem")

	blob := []byte("foo")
	blobPath := writeFile(t, td, string(blob), "foo.txt")

	rootOpts := &options.RootOptions{}
	keyOpts := options.KeyOpts{KeyRef: keyRef, BundlePath: bundlePath}

	// Test happy path
	if err := SignBlobCmd(t.Context(), rootOpts, keyOpts, blobPath, "", ""); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	assertOfflineBundle(t, bundlePath)
	assertBundleSignature(t, bundlePath, keys.PublicBytes, blob)

	// Test signing with a certificate
	rootCert, rootKey, _ := test.GenerateRootCa()
	cert, certPrivKey, _ := test.GenerateLeafCert("subject", "oidc-issuer", rootCert, rootKey)
	certPemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	signCertPath := writeFile(t, td, string(certPemBytes), "cert.pem")
	x509Encoded, err := x509.MarshalPKCS8PrivateKey(certPrivKey)
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	encBytes, err := encrypted.Encrypt(x509Encoded, nil)
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Bytes: encBytes,
		Type:  cosign.SigstorePrivateKeyPemType,
	})
	certPrivKeyRef := writeFile(t, td, string(pemBytes), "certkey.pem")
	keyOpts.KeyRef = certPrivKeyRef

	if err := SignBlobCmd(t.Context(), rootOpts, keyOpts, blobPath, signCertPath, ""); err != nil {
		t.Fatalf("unexpected error %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x509Encoded, err = x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	encBytes, err = encrypted.Encrypt(x509Encoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{
		Bytes: encBytes,
		Type:  cosign.SigstorePrivateKeyPemType,
	})

	// Test signing using Ed25519 key with custom signing config and no transparency log upload
	edKeyRef := writeFile(t, td, string(pemBytes), "ed_key.pem")
	keyOpts = options.KeyOpts{
		KeyRef:        edKeyRef,
		BundlePath:    bundlePath,
		SigningConfig: signcommon.NewEmptySigningConfig(),
	}
	if err := SignBlobCmd(t.Context(), rootOpts, keyOpts, blobPath, "", ""); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	assertEd25519Sig(t, pub, blob, readBundleSignature(t, bundlePath))

	// Test signing using Ed25519 key with default signing config and no transparency log upload
	keyOpts = options.KeyOpts{KeyRef: edKeyRef, BundlePath: bundlePath}
	if err := SignBlobCmd(t.Context(), rootOpts, keyOpts, blobPath, "", ""); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	assertEd25519Sig(t, pub, blob, readBundleSignature(t, bundlePath))
}

func TestSignBlobCmd_Stdin(t *testing.T) {
	td := t.TempDir()
	bundlePath := filepath.Join(td, "bundle.sigstore.json")

	keys, err := cosign.GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyRef := writeFile(t, td, string(keys.PrivateBytes), "key.pem")

	blob := []byte("streamed stdin payload")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = r.Close()
	})
	if _, err := w.Write(blob); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	rootOpts := &options.RootOptions{}
	keyOpts := options.KeyOpts{KeyRef: keyRef, BundlePath: bundlePath}
	if err := SignBlobCmd(t.Context(), rootOpts, keyOpts, "-", "", ""); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	assertOfflineBundle(t, bundlePath)
	assertBundleSignature(t, bundlePath, keys.PublicBytes, blob)
}

func writeFile(t *testing.T, td string, blob string, name string) string {
	// Write blob to disk
	blobPath := filepath.Join(td, name)
	if err := os.WriteFile(blobPath, []byte(blob), 0o644); err != nil {
		t.Fatal(err)
	}
	return blobPath
}

func readBundleSignature(t *testing.T, bundlePath string) []byte {
	t.Helper()
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("failed to read bundle: %v", err)
	}
	var bundle struct {
		MessageSignature struct {
			Signature string `json:"signature"`
		} `json:"messageSignature"`
	}
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		t.Fatalf("failed to unmarshal bundle: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(bundle.MessageSignature.Signature)
	if err != nil {
		t.Fatalf("failed to decode signature: %v", err)
	}
	return sig
}

func assertOfflineBundle(t *testing.T, bundlePath string) {
	t.Helper()
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("failed to read bundle: %v", err)
	}
	var bundle protobundle.Bundle
	if err := protojson.Unmarshal(bundleBytes, &bundle); err != nil {
		t.Fatalf("failed to unmarshal bundle: %v", err)
	}
	vm := bundle.GetVerificationMaterial()
	// Public key hint rules out a certificate or certificate chain (content is a oneof field).
	if vm.GetPublicKey() == nil {
		t.Errorf("expected a public key hint, got %T", vm.GetContent())
	}
	if n := len(vm.GetTlogEntries()); n != 0 {
		t.Errorf("expected no transparency log entries, got %d", n)
	}
	if n := len(vm.GetTimestampVerificationData().GetRfc3161Timestamps()); n != 0 {
		t.Errorf("expected no RFC 3161 timestamps, got %d", n)
	}
}

func assertBundleSignature(t *testing.T, bundlePath string, pubKeyPEM, payload []byte) {
	t.Helper()
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("failed to read bundle: %v", err)
	}
	var bundle protobundle.Bundle
	if err := protojson.Unmarshal(bundleBytes, &bundle); err != nil {
		t.Fatalf("failed to unmarshal bundle: %v", err)
	}
	ms := bundle.GetMessageSignature()
	if ms == nil {
		t.Fatal("expected message signature in bundle")
	}
	wantDigest := sha256.Sum256(payload)
	if !bytes.Equal(ms.GetMessageDigest().GetDigest(), wantDigest[:]) {
		t.Fatalf("digest mismatch: got %x, want %x", ms.GetMessageDigest().GetDigest(), wantDigest[:])
	}
	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey(pubKeyPEM)
	if err != nil {
		t.Fatalf("failed to unmarshal public key: %v", err)
	}
	verifier, err := signature.LoadDefaultVerifier(pubKey)
	if err != nil {
		t.Fatalf("failed to load verifier: %v", err)
	}
	if err := verifier.VerifySignature(bytes.NewReader(ms.GetSignature()), bytes.NewReader(payload)); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

func assertEd25519Sig(t *testing.T, pub ed25519.PublicKey, msg, sig []byte) {
	t.Helper()
	if ed25519.Verify(pub, msg, sig) {
		return
	}
	errString := "expected ed25519 signature"
	if ed25519.VerifyWithOptions(pub, msg, sig, &ed25519.Options{Hash: crypto.SHA512}) == nil {
		errString += ", received ed25519ph signature"
	}
	t.Fatal("signature verification failed: " + errString)
}
