// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package protobom

import (
	"fmt"
	"testing"

	"cel.dev/cel-go/cel"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	"github.com/policylabs/collector/predicate/spdx"
	"github.com/stretchr/testify/require"
)

// sbomPredicate returns an SPDX predicate whose document describes one
// package with the name given.
func sbomPredicate(name string) attestation.Predicate {
	return &generic.Predicate{
		Type: spdx.PredicateType,
		Data: fmt.Appendf(nil, `{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": %[1]q,
  "documentNamespace": "https://example.com/spdx/%[1]s",
  "creationInfo": {"created": "2026-01-02T15:04:05Z", "creators": ["Tool: test"]},
  "packages": [{"SPDXID": "SPDXRef-Package", "name": %[1]q, "downloadLocation": "NOASSERTION"}],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package"}]
}`, name),
	}
}

// TestSbomsVariable checks that the sboms variable can be read in every way
// its type allows: an expression that compiles has to evaluate. The variable
// holds the SBOMs in the order of their predicates.
func TestSbomsVariable(t *testing.T) {
	t.Parallel()
	plugin := New()
	env, err := cel.NewEnv(plugin.Library())
	require.NoError(t, err)

	other := &generic.Predicate{Type: "https://example.com/other", Data: []byte(`{}`)}

	for _, tc := range []struct {
		name  string
		preds []attestation.Predicate
		expr  string
	}{
		{
			name:  "size",
			preds: []attestation.Predicate{sbomPredicate("first"), sbomPredicate("second")},
			expr:  `size(sboms) == 2`,
		},
		{
			name:  "index",
			preds: []attestation.Predicate{sbomPredicate("first"), sbomPredicate("second")},
			expr:  `sboms[1].get_node_list().get_root_nodes()[0].name == "second"`,
		},
		{
			name:  "iterate-the-documents",
			preds: []attestation.Predicate{sbomPredicate("first"), sbomPredicate("second")},
			expr:  `sboms.map(s, s.get_node_list().get_root_nodes()[0].name) == ["first", "second"]`,
		},
		{
			name:  "all-the-documents",
			preds: []attestation.Predicate{sbomPredicate("first"), sbomPredicate("second")},
			expr:  `sboms.all(s, size(s.get_node_list().get_root_nodes()) == 1)`,
		},
		{
			name:  "only-sboms",
			preds: []attestation.Predicate{other, sbomPredicate("first"), other},
			expr:  `sboms.map(s, s.get_node_list().get_root_nodes()[0].name) == ["first"]`,
		},
		{
			name:  "by-index",
			preds: []attestation.Predicate{other, sbomPredicate("first"), sbomPredicate("second")},
			expr:  `size(sbomsByIndex) == 2 && sbomsByIndex[1].get_node_list().get_root_nodes()[0].name == "second" && sbomsByIndex.all(i, sbomsByIndex[i].get_node_list().get_root_nodes()[0].name == sboms[i].get_node_list().get_root_nodes()[0].name)`,
		},
		{
			name:  "no-sboms",
			preds: []attestation.Predicate{other},
			expr:  `size(sboms) == 0 && sboms.map(s, s.get_node_list()) == []`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ast, iss := env.Compile(tc.expr)
			require.NoError(t, iss.Err())
			program, err := env.Program(ast)
			require.NoError(t, err)

			result, _, err := program.Eval(plugin.VarValues(nil, nil, tc.preds))
			require.NoError(t, err)
			require.Equal(t, true, result.Value())
		})
	}
}
