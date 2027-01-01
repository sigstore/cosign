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

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestSanitizeTerminalOutput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "application/vnd.dev.sigstore.bundle.v0.3+json", "application/vnd.dev.sigstore.bundle.v0.3+json"},
		{"utf8 preserved", "héllo-日本語", "héllo-日本語"},
		{"osc52 and csi", "\x1b]52;c;ZXZpbA==\x07\x1b[2J\x1b[HFAKE", `\x1b]52;c;ZXZpbA==\x07\x1b[2J\x1b[HFAKE`},
		{"crlf injection", "ok\r\n- Verified: true", `ok\x0d\x0a- Verified: true`},
		{"c1 csi", "\u009b31mred", `\x9b31mred`},
		{"del", "a\x7fb", `a\x7fb`},
		{"bidi override", "a\u202eb\u2066c", `a\u202eb\u2066c`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeTerminalOutput(tc.in); got != tc.want {
				t.Fatalf("sanitizeTerminalOutput(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestInspectCmdSanitizesUntrustedFields(t *testing.T) {
	esc := "\x1b]52;c;ZXZpbA==\x07\x1b[2J\x1b[HFAKE-VERIFIED"
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": "https://example.com/" + esc,
		"subject":       []map[string]any{{"name": "artifact\r\n" + esc}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := &protobundle.Bundle{
		MediaType: "bad/" + esc,
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				PayloadType: "application/vnd.in-toto+json",
				Payload:     stmt,
			},
		},
	}
	data, err := protojson.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(t.TempDir(), "crafted.bundle")
	if err := os.WriteFile(bundlePath, data, 0600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := &InspectCmd{BundlePath: bundlePath, Out: &buf}
	if err := cmd.Exec(); err != nil {
		t.Fatalf("InspectCmd.Exec() error = %v", err)
	}
	out := buf.String()
	for _, bad := range []string{"\x1b", "\x07", "\r"} {
		if strings.Contains(out, bad) {
			t.Fatalf("output contains raw control byte %q:\n%q", bad, out)
		}
	}
	if !strings.Contains(out, `\x1b]52;c;ZXZpbA==\x07`) {
		t.Fatalf("expected escaped OSC 52 sequence in output:\n%s", out)
	}
}

func TestUpgradeBundleSanitizesMediaTypeError(t *testing.T) {
	esc := "\x1b]52;c;ZXZpbA==\x07\x1b[2JFAKE"
	raw, err := json.Marshal(map[string]any{
		"mediaType":            "bad/" + esc,
		"verificationMaterial": map[string]any{"publicKey": map[string]any{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = upgradeBundle(context.Background(), raw, nil)
	if err == nil {
		t.Fatal("expected error for unsupported media type")
	}
	msg := err.Error()
	for _, bad := range []string{"\x1b", "\x07"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("error contains raw control byte %q: %q", bad, msg)
		}
	}
	if !strings.Contains(msg, `\x1b]52;c;ZXZpbA==\x07`) {
		t.Fatalf("expected escaped OSC 52 sequence in error: %s", msg)
	}
}
