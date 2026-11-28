// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	"github.com/stretchr/testify/require"
)

func predicate(pt string) attestation.Predicate {
	return &generic.Predicate{Type: attestation.PredicateType(pt), Data: []byte(`{}`)}
}

func TestDerive(t *testing.T) {
	t.Parallel()
	scan, vex := predicate("scan"), predicate("vex")
	made := &generic.Predicate{Type: "report", Data: []byte(`{"clean":true}`), Parsed: "parsed"}

	// A derived predicate answers as the one it wraps
	derived := Derive(made, scan, vex)
	require.NotSame(t, attestation.Predicate(made), derived)
	require.Equal(t, made.GetType(), derived.GetType())
	require.Equal(t, made.GetData(), derived.GetData())
	require.Equal(t, made.GetParsed(), derived.GetParsed())

	// Nothing to mark it with, or nothing to mark
	require.Same(t, attestation.Predicate(made), Derive(made))
	require.Nil(t, Derive(nil, scan))
}

func TestOf(t *testing.T) {
	t.Parallel()
	scan, vex, sbom := predicate("scan"), predicate("vex"), predicate("sbom")

	// A predicate that comes from an attestation is its own evidence
	require.Equal(t, []attestation.Predicate{scan}, Of(scan))
	require.Empty(t, Of())
	require.Empty(t, Of(nil))

	// One a transformer made stands for what it was made from, not itself
	report := Derive(predicate("report"), scan, vex)
	require.Equal(t, []attestation.Predicate{scan, vex}, Of(report))

	// Made in two steps, it is traced back to the first inputs
	normalized := Derive(predicate("normalized"), scan)
	vexed := Derive(predicate("vexed"), normalized, vex)
	require.Equal(t, []attestation.Predicate{scan, vex}, Of(vexed))

	// A list names each attestation once, in order, whichever predicates
	// it is behind.
	require.Equal(t, []attestation.Predicate{sbom, scan, vex}, Of(sbom, report, normalized, scan, nil))
}
