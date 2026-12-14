//go:build pkcs11key
// +build pkcs11key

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

package pkcs11key

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/eclipse-keypont/crypto11"
	"github.com/miekg/pkcs11"
	"github.com/sigstore/cosign/v4/pkg/cosign/env"
	"github.com/sigstore/sigstore/pkg/signature"
	"golang.org/x/term"
)

var (
	ContextNotInitialized error = errors.New("context not initialized")
	SignerNotSet          error = errors.New("signer not set")
	CertNotSet            error = errors.New("certificate not set")
)

type Key struct {
	ctx    *crypto11.Context
	signer crypto.Signer
	cert   *x509.Certificate
}

func GetKeyWithURIConfig(config *Pkcs11UriConfig, askForPinIfNeeded bool) (*Key, error) {
	conf := &crypto11.Config{
		Path: config.ModulePath,
		Pin:  config.Pin,
	}

	// At least one of object and id must be specified.
	if len(config.KeyLabel) == 0 && len(config.KeyID) == 0 {
		return nil, errors.New("one of keyLabel and keyID must be set")
	}

	// At least one of token and slot-id must be specified.
	if config.TokenLabel == "" && config.SlotID == nil {
		return nil, errors.New("one of token and slot id must be set")
	}

	// modulePath must be specified and must point to the absolute path of the PKCS11 module.
	if !filepath.IsAbs(config.ModulePath) {
		return nil, errors.New("modulePath does not point to an absolute path")
	}
	info, err := os.Stat(config.ModulePath)
	if err != nil {
		return nil, fmt.Errorf("access modulePath: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("modulePath does not point to a regular file")
	}

	// If no PIN was specified, and if askForPinIfNeeded is true, check to see if COSIGN_PKCS11_PIN env var is set.
	if conf.Pin == "" && askForPinIfNeeded {
		conf.Pin = env.Getenv(env.VariablePKCS11Pin)

		// If COSIGN_PKCS11_PIN not set, check to see if CKF_LOGIN_REQUIRED is set in Token Info.
		// If it is, and if askForPinIfNeeded is true, ask the user for the PIN, otherwise, do not.
		if conf.Pin == "" {

			askForPinIfNeededFunc := func() error {
				p := pkcs11.New(config.ModulePath)
				if p == nil {
					return errors.New("failed to load PKCS11 module")
				}
				err := p.Initialize()
				if err != nil {
					return fmt.Errorf("initialize PKCS11 module: %w", err)
				}
				defer p.Destroy()
				defer p.Finalize()

				var tokenInfo pkcs11.TokenInfo
				bTokenFound := false
				if config.SlotID != nil {
					tokenInfo, err = p.GetTokenInfo(uint(*config.SlotID))
					if err != nil {
						return fmt.Errorf("get token info: %w", err)
					}
				} else {
					slots, err := p.GetSlotList(true)
					if err != nil {
						return fmt.Errorf("get slot list of PKCS11 module: %w", err)
					}

					for _, slot := range slots {
						currentTokenInfo, err := p.GetTokenInfo(slot)
						if err != nil {
							return fmt.Errorf("get token info: %w", err)
						}
						if currentTokenInfo.Label == config.TokenLabel {
							tokenInfo = currentTokenInfo
							bTokenFound = true
							break
						}
					}

					if !bTokenFound {
						return fmt.Errorf("could not find a slot for the token '%s'", config.TokenLabel)
					}
				}

				if tokenInfo.Flags&pkcs11.CKF_LOGIN_REQUIRED == pkcs11.CKF_LOGIN_REQUIRED {
					fmt.Fprintf(os.Stderr, "Enter PIN for key '%s' in PKCS11 token '%s': ", config.KeyLabel, config.TokenLabel)
					// Unnecessary convert of syscall.Stdin on *nix, but Windows is a uintptr
					// nolint:unconvert
					b, err := term.ReadPassword(int(syscall.Stdin))
					if err != nil {
						return fmt.Errorf("get pin: %w", err)
					}
					conf.Pin = string(b)
				}

				return nil
			}()

			err := askForPinIfNeededFunc
			if err != nil {
				return nil, err
			}
		}
	}

	// We must set one SlotID or tokenLabel, never both.
	// SlotID has priority over tokenLabel.
	if config.SlotID != nil {
		conf.SlotNumber = config.SlotID
	} else if config.TokenLabel != "" {
		conf.TokenLabel = config.TokenLabel
	}

	ctx, err := crypto11.Configure(conf)
	if err != nil {
		return nil, err
	}

	// If both keyID and keyLabel are set, keyID has priority.
	var signer crypto11.Signer
	if len(config.KeyID) != 0 {
		signer, err = ctx.FindKeyPair(config.KeyID, nil)
	} else if len(config.KeyLabel) != 0 {
		signer, err = ctx.FindKeyPair(nil, config.KeyLabel)
	}
	if err != nil {
		return nil, err
	}
	// FindKeyPair returns a nil signer with a nil error when no matching
	// key pair is found, so we must check explicitly to avoid handing back
	// a Key with a nil signer, which would later panic on use.
	if signer == nil {
		return nil, fmt.Errorf("%w: no key pair found for id=%q label=%q in slot/token", SignerNotSet, config.KeyID, config.KeyLabel)
	}

	// Key's corresponding cert might not exist,
	// therefore, we do not fail if it is the case.
	var cert *x509.Certificate

	ignoreCert := env.Getenv(env.VariablePKCS11IgnoreCertificate) == "1"

	if !ignoreCert {
		if len(config.KeyID) != 0 {
			cert, _ = ctx.FindCertificate(config.KeyID, nil, nil)
		} else if len(config.KeyLabel) != 0 {
			cert, _ = ctx.FindCertificate(nil, config.KeyLabel, nil)
		}
	}

	return &Key{ctx: ctx, signer: signer, cert: cert}, nil
}

func (k *Key) Certificate() (*x509.Certificate, error) {
	return k.cert, nil
}

func (k *Key) PublicKey(opts ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return k.signer.Public(), nil
}

// supportedHashFuncs are the hash functions accepted through
// WithCryptoSignerOpts when signing or verifying.
var supportedHashFuncs = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}

// defaultHash returns the hash function sigstore pairs with the key by
// default: SHA-384 for ECDSA P-384, SHA-512 for ECDSA P-521, and SHA-256 for
// ECDSA P-256 and RSA.
func (k *Key) defaultHash() (crypto.Hash, error) {
	details, err := signature.GetDefaultAlgorithmDetails(k.signer.Public())
	if err != nil {
		return 0, err
	}
	return details.GetHashType(), nil
}

func (k *Key) VerifySignature(sigReader, message io.Reader, opts ...signature.VerifyOption) error {
	sig, err := io.ReadAll(sigReader)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	defaultHash, err := k.defaultHash()
	if err != nil {
		return err
	}
	digest, hf, err := signature.ComputeDigestForVerifying(message, defaultHash, supportedHashFuncs, opts...)
	if err != nil {
		return err
	}

	switch kt := k.signer.Public().(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(kt, digest, sig) {
			return nil
		}
		return errors.New("invalid ecdsa signature")
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(kt, hf, digest, sig)
	}

	return fmt.Errorf("unsupported key type: %T", k.PublicKey)
}

func (k *Key) Verifier() (signature.Verifier, error) {
	if k.ctx == nil {
		return nil, ContextNotInitialized
	}
	if k.signer == nil {
		return nil, SignerNotSet
	}
	return k, nil
}

func (k *Key) Sign(ctx context.Context, rawPayload []byte) ([]byte, []byte, error) {
	hf, err := k.defaultHash()
	if err != nil {
		return nil, nil, err
	}
	h := hf.New()
	h.Write(rawPayload)
	digest := h.Sum(nil)
	sig, err := k.signer.Sign(rand.Reader, digest, hf)
	if err != nil {
		return nil, nil, err
	}
	return sig, digest, err
}

func (k *Key) SignMessage(message io.Reader, opts ...signature.SignOption) ([]byte, error) {
	defaultHash, err := k.defaultHash()
	if err != nil {
		return nil, err
	}
	digest, hf, err := signature.ComputeDigestForSigning(message, defaultHash, supportedHashFuncs, opts...)
	if err != nil {
		return nil, err
	}
	return k.signer.Sign(rand.Reader, digest, hf)
}

func (k *Key) SignerVerifier() (signature.SignerVerifier, error) {
	if k.ctx == nil {
		return nil, ContextNotInitialized
	}
	if k.signer == nil {
		return nil, SignerNotSet
	}
	return k, nil
}

func (k *Key) Close() {
	k.ctx.Close()

	k.signer = nil
	k.cert = nil
	k.ctx = nil
}
