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

// Command pqckeys writes the ML-DSA keys that the services in e2e_test_pqc.sh
// sign with.
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"flag"
	"log"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
)

func main() {
	dir := flag.String("dir", ".", "directory to write the keys to")
	password := flag.String("password", "", "password to encrypt the timestamp authority's key with")
	flag.Parse()

	if err := writeRekorKey(*dir); err != nil {
		log.Fatal(err)
	}
	if err := writeTSAKey(*dir, *password); err != nil {
		log.Fatal(err)
	}
}

func writeRekorKey(dir string) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return err
	}
	keyPEM, err := cryptoutils.MarshalPrivateKeyToPEM(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "rekor.key"), keyPEM, 0600); err != nil {
		return err
	}
	pubPEM, err := cryptoutils.MarshalPublicKeyToPEM(key.Public())
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "rekor.pub"), pubPEM, 0600)
}

func writeTSAKey(dir, password string) error {
	root, rootKey, err := testutils.GenerateMLDSARootCa()
	if err != nil {
		return err
	}
	intermediate, intermediateKey, err := testutils.GenerateMLDSASubordinateCa(root, rootKey)
	if err != nil {
		return err
	}
	leaf, leafKey, err := testutils.GenerateMLDSALeafCert(intermediate, intermediateKey)
	if err != nil {
		return err
	}

	chain, err := cryptoutils.MarshalCertificatesToPEM([]*x509.Certificate{leaf, intermediate, root})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "tsa-chain.pem"), chain, 0600); err != nil {
		return err
	}
	keyDER, err := cryptoutils.MarshalPrivateKeyToEncryptedDER(leafKey, cryptoutils.StaticPasswordFunc([]byte(password)))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "tsa.key"), cryptoutils.PEMEncode(cryptoutils.EncryptedSigstorePrivateKeyPEMType, keyDER), 0600)
}
