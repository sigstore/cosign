//go:build pkcs11key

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

package pkcs11key

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

// testKeys returns in-memory keys standing in for keys held on a PKCS#11
// token, together with the hash sigstore pairs with each by default.
func testKeys(t *testing.T) []struct {
	name   string
	signer crypto.Signer
	hash   crypto.Hash
} {
	t.Helper()
	newECDSA := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return []struct {
		name   string
		signer crypto.Signer
		hash   crypto.Hash
	}{
		{"ECDSA P-256", newECDSA(elliptic.P256()), crypto.SHA256},
		{"ECDSA P-384", newECDSA(elliptic.P384()), crypto.SHA384},
		{"ECDSA P-521", newECDSA(elliptic.P521()), crypto.SHA512},
		{"RSA 2048", rsaKey, crypto.SHA256},
	}
}

func TestDefaultHash(t *testing.T) {
	for _, tc := range testKeys(t) {
		t.Run(tc.name, func(t *testing.T) {
			k := &Key{signer: tc.signer}
			got, err := k.defaultHash()
			if err != nil {
				t.Fatalf("defaultHash: %v", err)
			}
			if got != tc.hash {
				t.Fatalf("defaultHash = %v, want %v", got, tc.hash)
			}
		})
	}
}

func TestSignMessageUsesKeyDefaultHash(t *testing.T) {
	msg := []byte("hello, world!")
	for _, tc := range testKeys(t) {
		t.Run(tc.name, func(t *testing.T) {
			k := &Key{signer: tc.signer}
			sig, err := k.SignMessage(bytes.NewReader(msg))
			if err != nil {
				t.Fatalf("SignMessage: %v", err)
			}
			// sigstore's default verifier for the public key is what a
			// verifier given only the public key uses.
			v, err := signature.LoadDefaultVerifier(tc.signer.Public())
			if err != nil {
				t.Fatal(err)
			}
			if err := v.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("default verifier rejected signature: %v", err)
			}
			if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("Key.VerifySignature rejected signature: %v", err)
			}
		})
	}
}

func TestSignUsesKeyDefaultHash(t *testing.T) {
	msg := []byte("hello, world!")
	for _, tc := range testKeys(t) {
		t.Run(tc.name, func(t *testing.T) {
			k := &Key{signer: tc.signer}
			sig, digest, err := k.Sign(context.Background(), msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			h := tc.hash.New()
			h.Write(msg)
			if want := h.Sum(nil); !bytes.Equal(digest, want) {
				t.Fatalf("Sign returned digest %x, want %v digest %x", digest, tc.hash, want)
			}
			v, err := signature.LoadDefaultVerifier(tc.signer.Public())
			if err != nil {
				t.Fatal(err)
			}
			if err := v.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("default verifier rejected signature: %v", err)
			}
		})
	}
}

func TestVerifySignatureUsesKeyDefaultHash(t *testing.T) {
	msg := []byte("hello, world!")
	for _, tc := range testKeys(t) {
		t.Run(tc.name, func(t *testing.T) {
			// Sign with sigstore's default signer for the key type, which
			// uses SHA-384 for P-384 and SHA-512 for P-521.
			s, err := signature.LoadDefaultSigner(tc.signer)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.SignMessage(bytes.NewReader(msg))
			if err != nil {
				t.Fatal(err)
			}
			h := tc.hash.New()
			h.Write(msg)
			digest := h.Sum(nil)

			k := &Key{signer: tc.signer}
			if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("VerifySignature over message: %v", err)
			}
			if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader(nil), options.WithDigest(digest)); err != nil {
				t.Fatalf("VerifySignature with WithDigest: %v", err)
			}
			if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader([]byte("tampered"))); err == nil {
				t.Fatal("VerifySignature accepted a signature over a different message")
			}
		})
	}
}

func TestVerifySignatureRejectsMismatchedHash(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello, world!")
	h := crypto.SHA256.New()
	h.Write(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}

	k := &Key{signer: priv}
	if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err == nil {
		t.Fatal("VerifySignature accepted a SHA-256 signature for a P-384 key without the hash being requested")
	}
	if err := k.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg), options.WithCryptoSignerOpts(crypto.SHA256)); err != nil {
		t.Fatalf("VerifySignature with an explicit SHA-256 hash: %v", err)
	}
}
