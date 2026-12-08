// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/policylabs/policy"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	signerOpts "github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"
)

const (
	pkiTestPredicate = "https://example.com/pki-scan/v1"
	pkiTestDigest    = "5f2b4c1d9e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c"
)

// pkiFixture is evidence signed with a certificate of a PKI, the root
// of that PKI and a policy the evidence satisfies, all in files.
type pkiFixture struct {
	evidence, root, policy string

	// signedPolicy is the policy, signed as the evidence is.
	signedPolicy string

	// signer is the principal of who signed the evidence: the
	// fingerprint of the root's key and the name in the certificate.
	signer string
}

func newPKIFixture(t *testing.T) *pkiFixture {
	t.Helper()
	dir := t.TempDir()
	issue := func(tmpl *x509.Certificate, pub crypto.PublicKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		require.NoError(t, err)
		tmpl.SerialNumber = serial
		tmpl.NotBefore = time.Now().Add(-time.Minute)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Test Root CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root := issue(rootTmpl, &rootKey.PublicKey, rootTmpl, rootKey)

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	leaf := issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Release signing"},
		EmailAddresses: []string{"release@example.com"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, public.Key, root, rootKey)

	artifact, err := signer.NewSigner().SignStatement(
		[]byte(`{
			"_type": "https://in-toto.io/Statement/v1",
			"subject": [{"name": "app", "digest": {"sha256": "`+pkiTestDigest+`"}}],
			"predicateType": "`+pkiTestPredicate+`",
			"predicate": {"findings": 0}
		}`),
		signerOpts.WithKey(signingKey), signerOpts.WithCertificateChain(leaf),
	)
	require.NoError(t, err)
	var bundle bytes.Buffer
	_, err = artifact.WriteTo(&bundle)
	require.NoError(t, err)

	rootPublic, err := key.NewParser().ParsePublicKey(
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: root.RawSubjectPublicKeyInfo}),
	)
	require.NoError(t, err)

	f := &pkiFixture{
		signer:   "x509::" + rootPublic.Fingerprint() + "::email:release@example.com",
		evidence: filepath.Join(dir, "scan.bundle.json"),
		root:     filepath.Join(dir, "root.pem"),
		policy:   filepath.Join(dir, "policy.json"),

		signedPolicy: filepath.Join(dir, "policy.bundle.json"),
	}
	require.NoError(t, os.WriteFile(f.evidence, bundle.Bytes(), 0o600))
	require.NoError(t, os.WriteFile(
		f.root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600,
	))
	policyData := []byte(`{
		"id": "scanned",
		"tenets": [{
			"id": "clean",
			"code": "predicates[0].data.findings == 0",
			"predicates": {"types": ["` + pkiTestPredicate + `"]}
		}]
	}`)
	require.NoError(t, os.WriteFile(f.policy, policyData, 0o600))

	statement, err := policy.NewSigner().Statement(policyData)
	require.NoError(t, err)
	statementJSON, err := statement.ToJson()
	require.NoError(t, err)
	artifact, err = signer.NewSigner().SignStatement(
		statementJSON, signerOpts.WithKey(signingKey), signerOpts.WithCertificateChain(leaf),
	)
	require.NoError(t, err)
	var signedPolicy bytes.Buffer
	_, err = artifact.WriteTo(&signedPolicy)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.signedPolicy, signedPolicy.Bytes(), 0o600))
	return f
}

// The verify commands and the compliance check take the PKI flags.
func TestPKIFlagsRegistered(t *testing.T) {
	t.Parallel()
	verify, _ := newVerifyCommand()
	check := newComplianceCheckCommand()
	for _, name := range pkiFlagNames {
		require.NotNil(t, verify.PersistentFlags().Lookup(name), "verify must take --%s", name)
		require.NotNil(t, check.PersistentFlags().Lookup(name), "compliance check must take --%s", name)
	}
}

// Without the flags signatures are verified with the default verifier.
// With them the options carry a verifier that trusts the certificates,
// and flags that make no sense are reported.
func TestPKISignatureVerifier(t *testing.T) {
	t.Parallel()
	f := newPKIFixture(t)

	t.Run("no flags", func(t *testing.T) {
		t.Parallel()
		opts := newVerifyOptions()
		require.NoError(t, validatePKI(opts.PKI))
		require.NoError(t, opts.LoadPublicKeys())
		require.Nil(t, opts.SignatureVerifier)
	})

	t.Run("trusted certificates", func(t *testing.T) {
		t.Parallel()
		opts := newVerifyOptions()
		opts.PKI.TrustedCertificatePaths = []string{f.root}
		require.NoError(t, validatePKI(opts.PKI))
		require.NoError(t, opts.LoadPublicKeys())
		require.NotNil(t, opts.SignatureVerifier)
	})

	t.Run("a timestamp required with nothing trusted", func(t *testing.T) {
		t.Parallel()
		opts := newVerifyOptions()
		opts.PKI.RequireTimestamp = true
		require.ErrorContains(t, validatePKI(opts.PKI), "--pki-trusted-certs")
	})

	t.Run("a file that holds no certificate", func(t *testing.T) {
		t.Parallel()
		opts := newVerifyOptions()
		opts.PKI.TrustedCertificatePaths = []string{f.policy}
		require.Error(t, validatePKI(opts.PKI))
		require.Error(t, opts.LoadPublicKeys())
	})
}

// Evidence signed under a PKI passes a policy when the command is told
// to trust the root of that PKI. The signer is pinned: an attestation
// handed to the command is otherwise admitted unsigned, and the run
// would pass without the signature ever verifying.
func TestVerifyCommandTrustsPKI(t *testing.T) {
	t.Parallel()
	f := newPKIFixture(t)

	cmd, _ := newVerifyCommand()
	cmd.PersistentPreRunE = nil
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{
		"sha256:" + pkiTestDigest,
		"--policy", f.policy,
		"--attestation", f.evidence,
		"--pki-trusted-certs", f.root,
		"--signer", f.signer,
		"--expiration=false",
	})
	require.NoError(t, cmd.Execute(), out.String())
}

// A policy signed under a PKI verifies when the command is told to
// trust the root of that PKI, the same trust the evidence gets, and its
// signer can be pinned. Not trusted, the run stops at the policy.
func TestVerifyCommandTrustsPKISignedPolicy(t *testing.T) {
	t.Parallel()
	f := newPKIFixture(t)

	run := func(args ...string) (string, error) {
		cmd, _ := newVerifyCommand()
		cmd.PersistentPreRunE = nil
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{
			"sha256:" + pkiTestDigest,
			"--policy", f.signedPolicy,
			"--attestation", f.evidence,
			"--expiration=false",
		}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		out, err := run("--pki-trusted-certs", f.root, "--policy-signer", f.signer)
		require.NoError(t, err, out)
	})

	t.Run("the pki is not trusted", func(t *testing.T) {
		t.Parallel()
		_, err := run()
		require.ErrorContains(t, err, "policy signature verification failed")
	})

	t.Run("another signer is pinned", func(t *testing.T) {
		t.Parallel()
		_, err := run(
			"--pki-trusted-certs", f.root,
			"--policy-signer", "x509::sha256:"+strings.Repeat("0", 64)+"::email:release@example.com",
		)
		require.ErrorContains(t, err, "policy signature verification failed")
	})
}
