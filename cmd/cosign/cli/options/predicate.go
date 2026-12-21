//
// Copyright 2021 The Sigstore Authors.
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

package options

import (
	"github.com/sigstore/cosign/v4/pkg/cosign/attestation"
	"github.com/spf13/cobra"
)

// Predicate type short names. These alias the definitions in
// github.com/sigstore/cosign/v4/pkg/cosign/attestation, which library code
// should use instead.
const (
	PredicateCustom    = attestation.PredicateCustom
	PredicateSLSA      = attestation.PredicateSLSA
	PredicateSLSA02    = attestation.PredicateSLSA02
	PredicateSLSA1     = attestation.PredicateSLSA1
	PredicateSPDX      = attestation.PredicateSPDX
	PredicateSPDXJSON  = attestation.PredicateSPDXJSON
	PredicateCycloneDX = attestation.PredicateCycloneDX
	PredicateLink      = attestation.PredicateLink
	PredicateVuln      = attestation.PredicateVuln
	PredicateOpenVEX   = attestation.PredicateOpenVEX
)

// PredicateTypeMap is the mapping between the predicate `type` option to predicate URI.
var PredicateTypeMap = attestation.PredicateTypeMap

// PredicateOptions is the wrapper for predicate related options.
type PredicateOptions struct {
	Type string
}

var _ Interface = (*PredicateOptions)(nil)

// AddFlags implements Interface
func (o *PredicateOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.Type, "type", "custom",
		"specify a predicate type (slsaprovenance|slsaprovenance02|slsaprovenance1|link|spdx|spdxjson|cyclonedx|vuln|openvex|custom) or an URI")
}

// ParsePredicateType parses the predicate `type` flag passed into a predicate URI, or validates `type` is a valid URI.
func ParsePredicateType(t string) (string, error) {
	return attestation.ParsePredicateType(t)
}

// PredicateLocalOptions is the wrapper for predicate related options.
type PredicateLocalOptions struct {
	PredicateOptions
	Path      string
	Statement string
}

var _ Interface = (*PredicateLocalOptions)(nil)

// AddFlags implements Interface
func (o *PredicateLocalOptions) AddFlags(cmd *cobra.Command) {
	o.PredicateOptions.AddFlags(cmd)

	cmd.Flags().StringVar(&o.Path, "predicate", "",
		"path to the predicate file.")

	cmd.Flags().StringVar(&o.Statement, "statement", "",
		"path to the statement file.")

	cmd.MarkFlagsOneRequired("predicate", "statement")
}

// PredicateRemoteOptions is the wrapper for remote predicate related options.
type PredicateRemoteOptions struct {
	PredicateOptions
}

var _ Interface = (*PredicateRemoteOptions)(nil)

// AddFlags implements Interface
func (o *PredicateRemoteOptions) AddFlags(cmd *cobra.Command) {
	o.PredicateOptions.AddFlags(cmd)
}
