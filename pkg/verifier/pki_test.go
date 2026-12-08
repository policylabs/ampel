// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/collector/repository/filesystem"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	soptions "github.com/policylabs/signer/options"
	sigstore "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	pkiPredicateType = "https://example.com/pki-scan/v1"
	pkiDigest        = "5f2b4c1d9e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c"
	pkiSignerEmail   = "release@example.com"
)

// testPKI is a root, an issuing CA under it and the certificate it
// issued to a signing key.
type testPKI struct {
	root, issuing, leaf *x509.Certificate
}

func newTestPKI(t *testing.T, signerKey crypto.PublicKey) *testPKI {
	t.Helper()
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
	authority := func(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			Subject:               pkix.Name{CommonName: name},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, priv
		}
		return issue(tmpl, &priv.PublicKey, parent, parentKey), priv
	}

	root, rootKey := authority("Test Root CA", nil, nil)
	issuing, issuingKey := authority("Test Issuing CA", root, rootKey)
	leaf := issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Release signing"},
		EmailAddresses: []string{pkiSignerEmail},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, signerKey, issuing, issuingKey)
	return &testPKI{root: root, issuing: issuing, leaf: leaf}
}

func certsPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, c := range certs {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out.Bytes()
}

// trusting returns a signature verifier that trusts the certificates.
func trusting(certs ...*x509.Certificate) *signer.Verifier {
	return signer.NewVerifier(func(o *soptions.Verifier) {
		o.TrustedCertificatesPEM = certsPEM(certs...)
	})
}

// principalUnder returns the principal of the test signer under a
// trusted certificate: the fingerprint of its key and the signer's name.
func principalUnder(t *testing.T, trusted *x509.Certificate) string {
	t.Helper()
	pub, err := key.NewParser().ParsePublicKey(
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: trusted.RawSubjectPublicKeyInfo}),
	)
	require.NoError(t, err)
	return "x509::" + pub.Fingerprint() + "::email:" + pkiSignerEmail
}

// TestVerifyPKISignedEvidence runs an attestation signed with a key and
// a certificate of an organization's PKI through the full Verify path.
// It is evidence only for a verifier told to trust that PKI, and a
// policy can pin the signer the certificate names.
func TestVerifyPKISignedEvidence(t *testing.T) {
	t.Parallel()

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	org := newTestPKI(t, public.Key)
	other := newTestPKI(t, public.Key)

	// The evidence: a statement about the subject, in a bundle that
	// carries the certificate and the issuing CA.
	artifact, err := signer.NewSigner().SignStatement(
		[]byte(`{
			"_type": "https://in-toto.io/Statement/v1",
			"subject": [{"name": "app", "digest": {"sha256": "`+pkiDigest+`"}}],
			"predicateType": "`+pkiPredicateType+`",
			"predicate": {"findings": 0}
		}`),
		soptions.WithKey(signingKey),
		soptions.WithCertificateChain(org.leaf, org.issuing),
	)
	require.NoError(t, err)
	var bundle bytes.Buffer
	_, err = artifact.WriteTo(&bundle)
	require.NoError(t, err)
	evidence := filepath.Join(t.TempDir(), "scan.bundle.json")
	require.NoError(t, os.WriteFile(evidence, bundle.Bytes(), 0o600))

	set, pcy, _, err := policy.NewCompiler().Compile([]byte(`{
		"id": "scanned",
		"tenets": [{
			"id": "clean",
			"code": "predicates[0].data.findings == 0",
			"predicates": {"types": ["` + pkiPredicateType + `"]}
		}]
	}`))
	require.NoError(t, err)
	var target any = pcy
	if set != nil {
		target = set
	}
	subject := &gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": pkiDigest}}

	verify := func(t *testing.T, mutate func(*VerificationOptions)) papi.Results {
		t.Helper()
		ampel, err := New()
		require.NoError(t, err)
		opts := NewVerificationOptions()
		opts.EnforceExpiration = false
		opts.AttestationFiles = []string{evidence}
		if mutate != nil {
			mutate(&opts)
		}
		res, err := ampel.Verify(t.Context(), &opts, target, subject)
		require.NoError(t, err)
		return res
	}
	identity := func(t *testing.T, principal string) string {
		t.Helper()
		id, err := sapi.NewIdentityFromPrincipal(principal)
		require.NoError(t, err)
		return id.Spec()
	}

	t.Run("not evidence when the pki is not trusted", func(t *testing.T) {
		t.Parallel()
		res := verify(t, nil)
		require.Equal(t, papi.StatusFAIL, res.GetStatus())
		require.Contains(t, failureMessages(t, res), ErrUnverifiedAttestations.Error())
	})

	t.Run("evidence when the root is trusted", func(t *testing.T) {
		t.Parallel()
		res := verify(t, func(o *VerificationOptions) { o.SignatureVerifier = trusting(org.root) })
		require.Equal(t, papi.StatusPASS, res.GetStatus(), failureMessages(t, res))
	})

	t.Run("not evidence when another pki is trusted", func(t *testing.T) {
		t.Parallel()
		res := verify(t, func(o *VerificationOptions) { o.SignatureVerifier = trusting(other.root) })
		require.Equal(t, papi.StatusFAIL, res.GetStatus())
		require.Contains(t, failureMessages(t, res), ErrUnverifiedAttestations.Error())
	})

	t.Run("the signer the certificate names can be pinned", func(t *testing.T) {
		t.Parallel()
		res := verify(t, func(o *VerificationOptions) {
			o.SignatureVerifier = trusting(org.root)
			o.IdentityStrings = []string{identity(t, principalUnder(t, org.root))}
		})
		require.Equal(t, papi.StatusPASS, res.GetStatus(), failureMessages(t, res))
	})

	t.Run("a signer under another root does not match", func(t *testing.T) {
		t.Parallel()
		res := verify(t, func(o *VerificationOptions) {
			o.SignatureVerifier = trusting(org.root)
			o.IdentityStrings = []string{identity(t, principalUnder(t, other.root))}
		})
		require.Equal(t, papi.StatusFAIL, res.GetStatus())
		require.Contains(t, failureMessages(t, res), "attestation identity validation failed")
	})
}

// TestVerifyPKISignedArtifact covers the signature of an artifact made
// with a key and a certificate of a PKI: a bundle next to the artifact,
// which a collector verifies and turns into a signature attestation. The
// collectors verify it with the verifier ampel is given.
func TestVerifyPKISignedArtifact(t *testing.T) {
	t.Parallel()

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	org := newTestPKI(t, public.Key)

	// The artifact and, next to it, the bundle with its signature.
	artifact := []byte("an artifact signed under a PKI\n")
	digest := sha256.Sum256(artifact)
	sig, err := key.NewSigner().SignDigest(signingKey, digest[:])
	require.NoError(t, err)
	bundle, err := protojson.Marshal(&sigstore.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &sigstore.VerificationMaterial{
			Content: &sigstore.VerificationMaterial_X509CertificateChain{
				X509CertificateChain: &protocommon.X509CertificateChain{
					Certificates: []*protocommon.X509Certificate{
						{RawBytes: org.leaf.Raw}, {RawBytes: org.issuing.Raw},
					},
				},
			},
		},
		Content: &sigstore.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:],
				},
				Signature: sig,
			},
		},
	})
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.bin"), artifact, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.bin.sigstore.json"), bundle, 0o600))

	// The policy wants the artifact signed by the release signer.
	id, err := sapi.NewIdentityFromPrincipal(principalUnder(t, org.root))
	require.NoError(t, err)
	set, pcy, _, err := policy.NewCompiler().Compile([]byte(`{
		"id": "signed",
		"tenets": [{
			"id": "has-signature",
			"code": "size(predicates) > 0",
			"predicates": {"types": ["` + string(filesystem.SignaturePredicateType) + `"]}
		}]
	}`))
	require.NoError(t, err)
	var target any = pcy
	if set != nil {
		target = set
	}
	subject := &gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": hex.EncodeToString(digest[:])}}

	verify := func(t *testing.T, sigVerifier *signer.Verifier, viaOptions bool) papi.Results {
		t.Helper()
		repo, err := filesystem.New(filesystem.WithInitString(dir))
		require.NoError(t, err)
		ampelOpts := []fnOpt{WithCollector(repo)}
		if !viaOptions {
			ampelOpts = append(ampelOpts, WithSignatureVerifier(sigVerifier))
		}
		ampel, err := New(ampelOpts...)
		require.NoError(t, err)
		opts := NewVerificationOptions()
		opts.EnforceExpiration = false
		opts.IdentityStrings = []string{id.Spec()}
		opts.SignatureVerifier = sigVerifier
		res, err := ampel.Verify(t.Context(), &opts, target, subject)
		require.NoError(t, err)
		return res
	}

	// A verifier with no sigstore instance, so that it never reaches the
	// network, that trusts the certificates.
	offline := func(certs ...*x509.Certificate) *signer.Verifier {
		return signer.NewVerifier(func(o *soptions.Verifier) {
			o.SigstoreRootsData = []byte(`{"roots":[]}`)
			o.TrustedCertificatesPEM = certsPEM(certs...)
		})
	}

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		res := verify(t, offline(org.root), false)
		require.Equal(t, papi.StatusPASS, res.GetStatus(), failureMessages(t, res))
	})

	t.Run("the verifier comes with the options only", func(t *testing.T) {
		t.Parallel()
		res := verify(t, offline(org.root), true)
		require.Equal(t, papi.StatusPASS, res.GetStatus(), failureMessages(t, res))
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		other := newTestPKI(t, public.Key)
		res := verify(t, offline(other.root), false)
		require.NotEqual(t, papi.StatusPASS, res.GetStatus())
	})
}
