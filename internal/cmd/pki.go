// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"

	"github.com/policylabs/signer"
	signerOpts "github.com/policylabs/signer/options"
)

// pkiFlagPrefix starts the names of the PKI verification flags.
const pkiFlagPrefix = "pki"

// pkiFlagNames are the PKI verification flags, for the help to place
// them with the rest of the evidence flags.
var pkiFlagNames = []string{pkiFlagPrefix + "-trusted-certs", pkiFlagPrefix + "-require-timestamp"}

// validatePKI checks the PKI verification flags when any was given.
func validatePKI(set *signerOpts.PKIVerifySet) error {
	if !set.Active() {
		return nil
	}
	if err := set.Validate(); err != nil {
		return fmt.Errorf("validating PKI verification config: %w", err)
	}
	return nil
}

// pkiSignatureVerifier returns the verifier of attestation signatures
// for the PKI flags given: one that, on top of what the default
// verifier checks, trusts the certificates of the organization's PKI.
// Without the flags it returns nil, and signatures are verified with
// the default verifier.
func pkiSignatureVerifier(set *signerOpts.PKIVerifySet) (*signer.Verifier, error) {
	if !set.Active() {
		return nil, nil
	}
	opts, err := set.BuildVerifier()
	if err != nil {
		return nil, fmt.Errorf("reading trusted PKI certificates: %w", err)
	}
	return signer.NewVerifier(func(o *signerOpts.Verifier) { *o = *opts }), nil
}
