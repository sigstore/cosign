//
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

package cli

import (
	"fmt"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestSortedTagsDeterministic(t *testing.T) {
	m := map[name.Tag][]v1.Layer{}
	for _, tag := range []string{"sha256-abc.sig", "sha256-abc.att", "sha256-abc.sbom"} {
		ref, err := name.NewTag(fmt.Sprintf("example.com/img:%s", tag))
		if err != nil {
			t.Fatal(err)
		}
		m[ref] = nil
	}

	want := []string{
		"example.com/img:sha256-abc.att",
		"example.com/img:sha256-abc.sbom",
		"example.com/img:sha256-abc.sig",
	}
	// Map iteration order is randomized, so repeat to catch a regression
	// back to ranging over the map directly.
	for i := 0; i < 50; i++ {
		got := sortedTags(m)
		if len(got) != len(want) {
			t.Fatalf("sortedTags returned %d tags, want %d", len(got), len(want))
		}
		for j, tag := range got {
			if tag.String() != want[j] {
				t.Fatalf("run %d: sortedTags[%d] = %q, want %q", i, j, tag.String(), want[j])
			}
		}
	}
}

func TestSortedOCIRelationsKeysDeterministic(t *testing.T) {
	digest := func(hex string) name.Digest {
		d, err := name.NewDigest(fmt.Sprintf("example.com/img@sha256:%s", hex))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	m := map[OCIRelationsKey][]v1.Layer{
		{artifactType: "application/vnd.example.sbom", artifactDigest: digest("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")}:        nil,
		{artifactType: "application/vnd.example.attestation", artifactDigest: digest("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")}: nil,
		{artifactType: "application/vnd.example.attestation", artifactDigest: digest("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")}: nil,
	}

	want := []OCIRelationsKey{
		{artifactType: "application/vnd.example.attestation", artifactDigest: digest("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")},
		{artifactType: "application/vnd.example.attestation", artifactDigest: digest("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")},
		{artifactType: "application/vnd.example.sbom", artifactDigest: digest("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")},
	}
	for i := 0; i < 50; i++ {
		got := sortedOCIRelationsKeys(m)
		if len(got) != len(want) {
			t.Fatalf("sortedOCIRelationsKeys returned %d keys, want %d", len(got), len(want))
		}
		for j, key := range got {
			if key != want[j] {
				t.Fatalf("run %d: sortedOCIRelationsKeys[%d] = %+v, want %+v", i, j, key, want[j])
			}
		}
	}
}
