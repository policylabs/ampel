// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/collector/envelope/dsse"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/repository/results"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	soptions "github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/policylabs/ampel/pkg/attest"
)

const (
	embedScanType   = "https://example.com/ampel/scan/v1"
	embedReviewType = "https://example.com/ampel/review/v1"
	embedDigest     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// embedFixture is evidence about one artifact: a scan and a review, each a
// DSSE envelope signed with a key the verifier is given, and a policy with
// one tenet on the scan and one on both.
type embedFixture struct {
	scan, review string
	scanData     []byte
	keys         []key.PublicKeyProvider
	subject      *gointoto.ResourceDescriptor
	policy       *papi.Policy
}

func newEmbedFixture(t *testing.T) *embedFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	signingKey, err := key.NewParser().ParsePrivateKeyProvider(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	require.NoError(t, err)
	verifyingKey, err := key.NewParser().ParsePublicKeyProvider(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	require.NoError(t, err)

	dir := t.TempDir()
	sign := func(name, predicateType string, predicate map[string]any) (string, []byte) {
		pred, err := structpb.NewStruct(predicate)
		require.NoError(t, err)
		stmt, err := protojson.Marshal(&gointoto.Statement{
			Type:          "https://in-toto.io/Statement/v1",
			Subject:       []*gointoto.ResourceDescriptor{{Name: "artifact", Digest: map[string]string{"sha256": embedDigest}}},
			PredicateType: predicateType,
			Predicate:     pred,
		})
		require.NoError(t, err)
		env, err := signer.NewSigner().SignStatementToDSSE(stmt, soptions.WithKey(signingKey))
		require.NoError(t, err)
		data, err := protojson.Marshal(env)
		require.NoError(t, err)
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path, data
	}

	f := &embedFixture{
		keys:    []key.PublicKeyProvider{verifyingKey},
		subject: &gointoto.ResourceDescriptor{Name: "artifact", Digest: map[string]string{"sha256": embedDigest}},
		policy: &papi.Policy{
			Id:   "embed",
			Meta: &papi.Meta{AssertMode: "AND"},
			Tenets: []*papi.Tenet{
				{
					Id:         "scanned",
					Code:       `predicates[0].data.findings == 0`,
					Predicates: &papi.PredicateSpec{Types: []string{embedScanType}},
				},
				{
					Id:         "reviewed",
					Code:       `size(predicates) == 2`,
					Predicates: &papi.PredicateSpec{Types: []string{embedScanType, embedReviewType}},
				},
			},
		},
	}
	f.scan, f.scanData = sign("scan.json", embedScanType, map[string]any{"findings": 0})
	f.review, _ = sign("review.json", embedReviewType, map[string]any{"approved": true})
	return f
}

// options returns the options to verify with the fixture's evidence files.
func (f *embedFixture) options(embed bool) *VerificationOptions {
	opts := whenTestOptions()
	opts.AttestationFiles = []string{f.scan, f.review}
	opts.Keys = f.keys
	opts.EmbedEvidence = embed
	return opts
}

// refs returns the references of a tenet's result by predicate type.
func refs(t *testing.T, res papi.Results, tenet string) map[string]*gointoto.ResourceDescriptor {
	t.Helper()
	result, ok := res.(*papi.Result)
	require.True(t, ok, "%T", res)
	for _, eval := range result.GetEvalResults() {
		if eval.GetId() != tenet {
			continue
		}
		ret := map[string]*gointoto.ResourceDescriptor{}
		for _, s := range eval.GetStatements() {
			ret[s.GetType()] = s.GetAttestation()
		}
		return ret
	}
	t.Fatalf("no result for tenet %q", tenet)
	return nil
}

func TestEmbedEvidence(t *testing.T) {
	t.Parallel()
	f := newEmbedFixture(t)

	ampel, err := New()
	require.NoError(t, err)
	res, err := ampel.Verify(t.Context(), f.options(true), f.policy, f.subject)
	require.NoError(t, err)
	require.Equal(t, papi.StatusPASS, res.GetStatus(), res)

	// The first reference to each attestation carries it as it was read,
	// with its media type...
	scanned, reviewed := refs(t, res, "scanned"), refs(t, res, "reviewed")
	require.Equal(t, f.scanData, scanned[embedScanType].GetContent())
	require.Equal(t, dsse.MediaType, scanned[embedScanType].GetMediaType())
	require.NotEmpty(t, reviewed[embedReviewType].GetContent())

	// ... and the next one only says which it is.
	require.Empty(t, reviewed[embedScanType].GetContent())
	require.Equal(t, scanned[embedScanType].GetDigest(), reviewed[embedScanType].GetDigest())
	require.NotEmpty(t, reviewed[embedScanType].GetDigest())

	// Without the option the results reference the evidence as before
	ampel, err = New()
	require.NoError(t, err)
	res, err = ampel.Verify(t.Context(), f.options(false), f.policy, f.subject)
	require.NoError(t, err)
	require.Equal(t, papi.StatusPASS, res.GetStatus())
	for _, tenet := range []string{"scanned", "reviewed"} {
		for predicateType, rd := range refs(t, res, tenet) {
			require.Empty(t, rd.GetContent(), predicateType)
			require.Empty(t, rd.GetMediaType(), predicateType)
			require.NotEmpty(t, rd.GetDigest(), predicateType)
		}
	}
}

// Results that embed their evidence are enough to verify again: the results
// repository serves the attestations they carry, and they are verified and
// evaluated as they were the first time.
func TestVerifyAgainFromResults(t *testing.T) {
	t.Parallel()
	f := newEmbedFixture(t)

	ampel, err := New()
	require.NoError(t, err)
	first, err := ampel.Verify(t.Context(), f.options(true), f.policy, f.subject)
	require.NoError(t, err)
	require.Equal(t, papi.StatusPASS, first.GetStatus())

	path := filepath.Join(t.TempDir(), "results.intoto.json")
	require.NoError(t, attest.New().AttestToFile(path, first))

	again := func(keys []key.PublicKeyProvider, embed bool) papi.Results {
		t.Helper()
		repo, err := results.New(results.WithPath(path))
		require.NoError(t, err)
		ampel, err := New(WithCollector(repo))
		require.NoError(t, err)
		// Nothing but the results: no evidence files
		opts := whenTestOptions()
		opts.Keys = keys
		opts.EmbedEvidence = embed
		res, err := ampel.Verify(t.Context(), opts, f.policy, f.subject)
		require.NoError(t, err)
		return res
	}

	second := again(f.keys, true)
	require.Equal(t, papi.StatusPASS, second.GetStatus(), second)

	// The same attestations were evaluated, and the new results carry them
	// in turn.
	for _, tenet := range []string{"scanned", "reviewed"} {
		want, got := refs(t, first, tenet), refs(t, second, tenet)
		require.Len(t, got, len(want), tenet)
		for predicateType := range want {
			require.Equal(t, want[predicateType].GetDigest(), got[predicateType].GetDigest(), predicateType)
		}
	}
	require.Equal(t, f.scanData, refs(t, second, "scanned")[embedScanType].GetContent())

	// The evidence read back is verified, not trusted: without the key
	// that signed it, it is not admitted.
	unverified := again(nil, false)
	require.Equal(t, papi.StatusFAIL, unverified.GetStatus())

	// Results that do not embed the evidence have nothing to verify from
	ampel, err = New()
	require.NoError(t, err)
	plain, err := ampel.Verify(t.Context(), f.options(false), f.policy, f.subject)
	require.NoError(t, err)
	require.NoError(t, attest.New().AttestToFile(path, plain))
	require.Equal(t, papi.StatusFAIL, again(f.keys, false).GetStatus())
}

// The attestations that link the subjects of a chain are evidence too, and
// are embedded in the link that records them. One passed as a bare document
// is kept as the statement it was evaluated as, with the subject it was
// given.
func TestEmbedChainEvidence(t *testing.T) {
	t.Parallel()
	opts := whenTestOptions()
	opts.AttestationFiles = []string{"testdata/wtf-frontend.spdx.json", "testdata/link1.json"}
	opts.AdmitUnverified = true
	opts.EmbedEvidence = true
	subject := &gointoto.ResourceDescriptor{
		Name:   "test",
		Digest: map[string]string{"sha256": "851074691728c479a4c83628de8310eaca792cc7"},
	}
	policy := &papi.Policy{
		Id:   "chain",
		Meta: &papi.Meta{},
		Chain: []*papi.ChainLink{{Source: &papi.ChainLink_Predicate{Predicate: &papi.ChainedPredicate{
			Type:     "https://spdx.dev/Document",
			Selector: "'sha1:856314ba21181a746186c24f1647d06e45048964'",
		}}}},
		Predicates: &papi.PredicateSpec{Types: []string{"https://example.com/"}},
		Tenets:     []*papi.Tenet{{Id: "t1", Code: "true"}},
	}

	ampel, err := New()
	require.NoError(t, err)
	res, err := ampel.Verify(t.Context(), opts, policy, subject)
	require.NoError(t, err)
	require.Equal(t, papi.StatusPASS, res.GetStatus(), res)

	result, ok := res.(*papi.Result)
	require.True(t, ok)
	require.Len(t, result.GetChain(), 1)
	link := result.GetChain()[0].GetLink().GetAttestation()
	require.NotEmpty(t, link.GetContent())
	require.Equal(t, "application/vnd.in-toto+json", link.GetMediaType())

	// The SBOM is carried as the statement about the subject under
	// verification that it was evaluated as.
	stmt := &gointoto.Statement{}
	require.NoError(t, protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(link.GetContent(), stmt))
	require.Equal(t, "https://spdx.dev/Document", stmt.GetPredicateType())
	require.Len(t, stmt.GetSubject(), 1)
	require.Equal(t, subject.GetDigest(), stmt.GetSubject()[0].GetDigest())

	// And the statement the tenet was evaluated on, as it was read
	statement, err := os.ReadFile("testdata/link1.json")
	require.NoError(t, err)
	require.Equal(t, statement, refs(t, res, "t1")["https://example.com/"].GetContent())
}
