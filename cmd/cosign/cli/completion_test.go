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
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestCompletion(t *testing.T) {
	tests := []struct {
		shell  string
		marker string
	}{
		{shell: "bash", marker: "# bash completion for cosign"},
		{shell: "zsh", marker: "#compdef cosign"},
		{shell: "fish", marker: "# fish completion for cosign"},
		{shell: "powershell", marker: "# powershell completion for cosign"},
	}

	for _, tt := range tests {
		t.Run(tt.shell, func(t *testing.T) {
			execute := func(out io.Writer) error {
				root := &cobra.Command{Use: "cosign", SilenceUsage: true, SilenceErrors: true}
				root.AddCommand(Completion())
				root.SetOut(out)
				root.SetArgs([]string{"completion", tt.shell})
				return root.Execute()
			}

			t.Run("output", func(t *testing.T) {
				var out bytes.Buffer
				if err := execute(&out); err != nil {
					t.Fatalf("completion failed: %v", err)
				}
				if !strings.Contains(out.String(), tt.marker) {
					t.Errorf("completion output did not contain %q", tt.marker)
				}
			})

			t.Run("write error", func(t *testing.T) {
				if err := execute(failingCompletionWriter{}); !errors.Is(err, io.ErrClosedPipe) {
					t.Errorf("completion returned %v, want %v", err, io.ErrClosedPipe)
				}
			})
		})
	}
}

type failingCompletionWriter struct{}

func (failingCompletionWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}
