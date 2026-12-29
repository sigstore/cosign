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
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	ttestdata "github.com/google/certificate-transparency-go/trillian/testdata"
	"github.com/sigstore/rekor/pkg/generated/models"
)

var (
	demoLogID = [32]byte{19, 56, 222, 93, 229, 36, 102, 128, 227, 214, 3, 121, 93, 175, 126, 236, 97, 217, 34, 32, 40, 233, 98, 27, 46, 179, 164, 251, 84, 10, 60, 57}
)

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
