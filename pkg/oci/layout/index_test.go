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

package layout

import (
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/sigstore/cosign/v4/pkg/oci/signed"
)

func TestSignedImageIndexRefusesMultipleRoots(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra string // kind of the entry added after the signed index
	}{
		{name: "index and image", extra: imageAnnotation},
		{name: "two indexes", extra: imageIndexAnnotation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			idx, err := random.Index(100, 1, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteSignedImageIndex(tmp, signed.ImageIndex(idx)); err != nil {
				t.Fatal(err)
			}

			// what cosign save writes must still load
			sii, err := SignedImageIndex(tmp)
			if err != nil {
				t.Fatalf("SignedImageIndex() on a saved layout = %v", err)
			}
			if got, err := sii.SignedImageIndex(v1.Hash{}); err != nil || got == nil {
				t.Fatalf("SignedImageIndex(v1.Hash{}) = %v, %v", got, err)
			}

			img, err := random.Image(100, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := appendImage(layout.Path(tmp), img, tc.extra); err != nil {
				t.Fatal(err)
			}
			if _, err := SignedImageIndex(tmp); err == nil || !strings.Contains(err.Error(), "expected at most one") {
				t.Fatalf("SignedImageIndex() with a second root = %v, want an error", err)
			}
		})
	}
}
