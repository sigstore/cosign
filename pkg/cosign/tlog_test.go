// Copyright 2022 The Sigstore Authors.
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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	ttestdata "github.com/google/certificate-transparency-go/trillian/testdata"
	"github.com/sigstore/rekor/pkg/generated/models"
	rtypes "github.com/sigstore/rekor/pkg/types"
	hashedrekord_v001 "github.com/sigstore/rekor/pkg/types/hashedrekord/v0.0.1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/tuf"
)

var (
	demoLogID = [32]byte{19, 56, 222, 93, 229, 36, 102, 128, 227, 214, 3, 121, 93, 175, 126, 236, 97, 217, 34, 32, 40, 233, 98, 27, 46, 179, 164, 251, 84, 10, 60, 57}
)

func TestGetRekorPubKeys(t *testing.T) {
	t.Setenv("TUF_ROOT", t.TempDir())
	keys, err := GetRekorPubs(context.Background())
	if err != nil {
		t.Fatalf("Unexpected error calling GetRekorPubs, expected nil: %v", err)
	}
	if len(keys.Keys) == 0 {
		t.Errorf("expected 1 or more keys, got 0")
	}
	// check that the mapping of key digest to key is correct
	for logID, key := range keys.Keys {
		expectedLogID, err := GetTransparencyLogID(key.PubKey)
		if err != nil {
			t.Fatalf("unexpected error generated log ID: %v", err)
		}
		if logID != expectedLogID {
			t.Fatalf("key digests are not equal")
		}
	}
}

func TestGetCTLogID(t *testing.T) {
	block, _ := pem.Decode([]byte(ttestdata.DemoPublicKey))
	pk, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("unexpected error loading public key: %v", err)
	}

	got, err := GetTransparencyLogID(pk)
	if err != nil {
		t.Fatalf("error getting logid: %v", err)
	}

	if want := hex.EncodeToString(demoLogID[:]); got != want {
		t.Errorf("logID: \n%v want \n%v", got, want)
	}
}

func TestVerifyTLogEntryOfflineFailsWithInvalidPublicKey(t *testing.T) {
	// Then try to validate with keys that are not ecdsa.PublicKey and should
	// fail.
	var rsaPrivKey crypto.PrivateKey
	rsaPrivKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("Unable to create RSA test key: %v", err)
	}
	var signer crypto.Signer
	var ok bool
	if signer, ok = rsaPrivKey.(crypto.Signer); !ok {
		t.Fatalf("Unable to create signer out of RSA test key: %v", err)
	}
	rsaPEM, err := cryptoutils.MarshalPublicKeyToPEM(signer.Public())
	if err != nil {
		t.Fatalf("Unable to marshal RSA test key: %v", err)
	}
	rekorPubKeys := NewTrustedTransparencyLogPubKeys()
	if err = rekorPubKeys.AddTransparencyLogPubKey(rsaPEM, tuf.Active); err != nil {
		t.Fatalf("failed to add RSA key to transparency log public keys: %v", err)
	}

	// generate a valid log entry with valid inclusion proof
	sigSigner, err := signature.LoadRSAPKCS1v15Signer(rsaPrivKey.(*rsa.PrivateKey), crypto.SHA256)
	if err != nil {
		t.Fatalf("Unable to load RSA signer")
	}
	ctx := context.Background()
	blob := []byte("foo")
	blobSignature, err := sigSigner.SignMessage(bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	logID := calculateLogID(t, signer.Public())
	payloadHash := sha256.Sum256(blob)
	artifactProperties := rtypes.ArtifactProperties{
		ArtifactHash:   hex.EncodeToString(payloadHash[:]),
		SignatureBytes: blobSignature,
		PublicKeyBytes: [][]byte{rsaPEM},
		PKIFormat:      "x509",
	}
	entryProps, err := hashedrekord_v001.V001Entry{}.CreateFromArtifactProperties(ctx, artifactProperties)
	if err != nil {
		t.Fatal(err)
	}
	rekorEntry, err := rtypes.UnmarshalEntry(entryProps)
	if err != nil {
		t.Fatal(err)
	}
	canonicalEntry, err := rekorEntry.Canonicalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lea := &models.LogEntryAnon{
		Body:           base64.StdEncoding.EncodeToString(canonicalEntry),
		LogIndex:       new(int64(0)),
		LogID:          new(logID),
		IntegratedTime: new(time.Now().Unix()),
	}
	entryUUID, err := ComputeLeafHash(lea)
	if err != nil {
		t.Fatal(err)
	}
	lea.Verification = &models.LogEntryAnonVerification{
		InclusionProof: &models.InclusionProof{
			LogIndex: new(int64(0)),
			TreeSize: new(int64(1)),
			RootHash: new(hex.EncodeToString(entryUUID)),
			Hashes:   []string{},
		},
	}

	err = VerifyTLogEntryOffline(ctx, lea, &rekorPubKeys, nil)
	if err == nil {
		t.Fatal("Wanted error got none")
	}
	if !strings.Contains(err.Error(), "is not type ecdsa.PublicKey") {
		t.Fatalf("Did not get expected error message, wanted 'is not type ecdsa.PublicKey' got: %v", err)
	}
}

func TestComputeLeafHash(t *testing.T) {
	payload := []byte("hello")
	expected := sha256.Sum256(append([]byte{0}, payload...))

	tests := []struct {
		name          string
		body          any
		wantHash      []byte
		wantErrSubstr string
	}{
		{
			name:     "success",
			body:     base64.StdEncoding.EncodeToString(payload),
			wantHash: expected[:],
		},
		{
			name:          "invalid base64",
			body:          "%%%",
			wantErrSubstr: "illegal base64 data",
		},
		{
			name:          "nil body",
			body:          nil,
			wantErrSubstr: "invalid body type",
		},
		{
			name:          "bytes body",
			body:          []byte("not a string"),
			wantErrSubstr: "invalid body type",
		},
		{
			name:          "object body",
			body:          map[string]any{"k": "v"},
			wantErrSubstr: "invalid body type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ComputeLeafHash(&models.LogEntryAnon{Body: tt.body})
			if tt.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrSubstr) {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tt.wantHash) {
				t.Fatalf("unexpected hash")
			}
		})
	}

	t.Run("nil entry", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("unexpected panic: %v", r)
			}
		}()
		_, err := ComputeLeafHash(nil)
		if err == nil {
			t.Fatalf("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "tlog entry not provided") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestVerifyTLogEntryOfflineRejectsMalformedEntryWithoutPanic(t *testing.T) {
	t.Setenv("TUF_ROOT", t.TempDir())

	ctx := context.Background()
	rekorPubKeys := NewTrustedTransparencyLogPubKeys()
	rekorPubKeys.Keys = map[string]TransparencyLogPubKey{}

	rsaPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("unable to create RSA test key: %v", err)
	}
	rsaPEM, err := cryptoutils.MarshalPublicKeyToPEM(&rsaPrivKey.PublicKey)
	if err != nil {
		t.Fatalf("unable to marshal RSA test key: %v", err)
	}
	sigSigner, err := signature.LoadRSAPKCS1v15Signer(rsaPrivKey, crypto.SHA256)
	if err != nil {
		t.Fatalf("unable to load RSA signer: %v", err)
	}
	blob := []byte("foo")
	blobSignature, err := sigSigner.SignMessage(bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256.Sum256(blob)
	entryProps, err := hashedrekord_v001.V001Entry{}.CreateFromArtifactProperties(ctx, rtypes.ArtifactProperties{
		ArtifactHash:   hex.EncodeToString(payloadHash[:]),
		SignatureBytes: blobSignature,
		PublicKeyBytes: [][]byte{rsaPEM},
		PKIFormat:      "x509",
	})
	if err != nil {
		t.Fatal(err)
	}
	rekorEntry, err := rtypes.UnmarshalEntry(entryProps)
	if err != nil {
		t.Fatal(err)
	}
	canonicalEntry, err := rekorEntry.Canonicalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	validBody := base64.StdEncoding.EncodeToString(canonicalEntry)
	leafHash, err := ComputeLeafHash(&models.LogEntryAnon{Body: validBody})
	if err != nil {
		t.Fatal(err)
	}
	validRootHash := hex.EncodeToString(leafHash)
	validProof := &models.LogEntryAnonVerification{
		InclusionProof: &models.InclusionProof{
			LogIndex:   new(int64(0)),
			TreeSize:   new(int64(1)),
			RootHash:   new(validRootHash),
			Checkpoint: new("rekor.sigstore.dev - 1\n1\nhash\n\n\u2014 rekor.sigstore.dev sig\n"),
		},
	}

	tests := []struct {
		name            string
		lea             *models.LogEntryAnon
		trustedMaterial root.TrustedMaterial
		wantErrSubstr   string
	}{
		{
			name:          "nil entry",
			lea:           nil,
			wantErrSubstr: "tlog entry not provided",
		},
		{
			name: "nil root hash",
			lea: &models.LogEntryAnon{
				Body:           "",
				LogIndex:       new(int64(0)),
				LogID:          new(""),
				IntegratedTime: new(time.Now().Unix()),
				Verification: &models.LogEntryAnonVerification{
					InclusionProof: &models.InclusionProof{
						LogIndex: new(int64(0)),
						TreeSize: new(int64(1)),
						RootHash: nil,
					},
				},
			},
			wantErrSubstr: "inclusion proof fields not provided",
		},
		{
			name: "nil log index",
			lea: &models.LogEntryAnon{
				Body:           "",
				LogIndex:       new(int64(0)),
				LogID:          new(""),
				IntegratedTime: new(time.Now().Unix()),
				Verification: &models.LogEntryAnonVerification{
					InclusionProof: &models.InclusionProof{
						LogIndex: nil,
						TreeSize: new(int64(1)),
						RootHash: new(""),
					},
				},
			},
			wantErrSubstr: "inclusion proof fields not provided",
		},
		{
			name: "nil tree size",
			lea: &models.LogEntryAnon{
				Body:           "",
				LogIndex:       new(int64(0)),
				LogID:          new(""),
				IntegratedTime: new(time.Now().Unix()),
				Verification: &models.LogEntryAnonVerification{
					InclusionProof: &models.InclusionProof{
						LogIndex: new(int64(0)),
						TreeSize: nil,
						RootHash: new(""),
					},
				},
			},
			wantErrSubstr: "inclusion proof fields not provided",
		},
		{
			name: "non-string body",
			lea: &models.LogEntryAnon{
				Body:           []byte("not a string"),
				LogIndex:       new(int64(0)),
				LogID:          new(""),
				IntegratedTime: new(time.Now().Unix()),
				Verification: &models.LogEntryAnonVerification{
					InclusionProof: &models.InclusionProof{
						LogIndex: new(int64(0)),
						TreeSize: new(int64(1)),
						RootHash: new(""),
					},
				},
			},
			wantErrSubstr: "invalid body type",
		},
		{
			name: "nil top-level log ID with legacy TUF",
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       new(int64(0)),
				LogID:          nil,
				IntegratedTime: new(time.Now().Unix()),
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name:            "nil top-level log ID with trusted material",
			trustedMaterial: &root.BaseTrustedMaterial{},
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       new(int64(0)),
				LogID:          nil,
				IntegratedTime: new(time.Now().Unix()),
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name: "nil integrated time with legacy TUF",
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       new(int64(0)),
				LogID:          new("deadbeef"),
				IntegratedTime: nil,
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name:            "nil integrated time with trusted material",
			trustedMaterial: &root.BaseTrustedMaterial{},
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       new(int64(0)),
				LogID:          new("deadbeef"),
				IntegratedTime: nil,
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name: "nil top-level log index with legacy TUF",
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       nil,
				LogID:          new("deadbeef"),
				IntegratedTime: new(time.Now().Unix()),
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name:            "nil top-level log index with trusted material",
			trustedMaterial: &root.BaseTrustedMaterial{},
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       nil,
				LogID:          new("deadbeef"),
				IntegratedTime: new(time.Now().Unix()),
				Verification:   validProof,
			},
			wantErrSubstr: "tlog entry fields not provided",
		},
		{
			name:            "nil checkpoint with trusted material",
			trustedMaterial: &root.BaseTrustedMaterial{},
			lea: &models.LogEntryAnon{
				Body:           validBody,
				LogIndex:       new(int64(0)),
				LogID:          new("deadbeef"),
				IntegratedTime: new(time.Now().Unix()),
				Verification: &models.LogEntryAnonVerification{
					InclusionProof: &models.InclusionProof{
						LogIndex:   new(int64(0)),
						TreeSize:   new(int64(1)),
						RootHash:   new(validRootHash),
						Checkpoint: nil,
					},
				},
			},
			wantErrSubstr: "inclusion proof checkpoint not provided",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("unexpected panic: %v", r)
				}
			}()

			err := VerifyTLogEntryOffline(ctx, tt.lea, &rekorPubKeys, tt.trustedMaterial)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErrSubstr) {
				t.Fatalf("unexpected error: got %q, want substring %q", err.Error(), tt.wantErrSubstr)
			}
		})
	}
}
