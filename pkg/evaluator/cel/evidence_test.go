// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cel

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/ampel/pkg/evaluator/options"
	"github.com/policylabs/ampel/pkg/evidence"
)

// The statements a tenet's result references are the attestations it was
// evaluated on. For a predicate a transformer made, those are the ones it
// was made from: the predicate itself is not an attestation and has nothing
// to be referenced by.
func TestExecTenetReferencesEvidence(t *testing.T) {
	t.Parallel()
	attested := func(pt, uri, digest string) attestation.Predicate {
		return &generic.Predicate{
			Type: attestation.PredicateType(pt),
			Data: []byte(`{}`),
			Source: &intoto.ResourceDescriptor{
				Name: uri, Uri: uri, Digest: map[string]string{"sha256": digest},
			},
		}
	}
	scan := attested("https://example.com/scan", "jsonl:evidence.jsonl#0", "aa")
	vex := attested("https://example.com/vex", "jsonl:evidence.jsonl#1", "bb")
	sbom := attested("https://example.com/sbom", "jsonl:evidence.jsonl#2", "cc")
	report := evidence.Derive(&generic.Predicate{Type: "https://example.com/report", Data: []byte(`{}`)}, scan, vex)

	e, err := New()
	require.NoError(t, err)
	opts := options.Default
	res, err := e.ExecTenet(t.Context(), &opts, &papi.Tenet{Id: "t", Code: "true"}, []attestation.Predicate{sbom, report})
	require.NoError(t, err)
	require.Equal(t, papi.StatusPASS, res.GetStatus())

	type ref struct{ predicateType, uri, digest string }
	got := make([]ref, 0, len(res.GetStatements()))
	for _, s := range res.GetStatements() {
		got = append(got, ref{s.GetType(), s.GetAttestation().GetUri(), s.GetAttestation().GetDigest()["sha256"]})
	}
	require.Equal(t, []ref{
		{"https://example.com/sbom", "jsonl:evidence.jsonl#2", "cc"},
		{"https://example.com/scan", "jsonl:evidence.jsonl#0", "aa"},
		{"https://example.com/vex", "jsonl:evidence.jsonl#1", "bb"},
	}, got)
}
