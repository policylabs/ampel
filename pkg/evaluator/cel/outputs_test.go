// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cel

import (
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/ampel/pkg/evaluator/options"
)

// TestExecTenetOutputs checks that the result of a tenet has every output
// the tenet declares, and not only those its code read: an output is what
// the tenet reports, whether or not its verdict depends on it.
func TestExecTenetOutputs(t *testing.T) {
	t.Parallel()
	preds := []attestation.Predicate{
		&generic.Predicate{Type: "https://example.com/data", Data: []byte(`{"name": "widget"}`)},
	}
	output := func(code string) *papi.Output { return &papi.Output{Code: code} }

	for _, tc := range []struct {
		name    string
		tenet   *papi.Tenet
		status  string
		outputs map[string]any
	}{
		{
			name: "read-by-the-code",
			tenet: &papi.Tenet{
				Code:    `outputs.name == "widget"`,
				Outputs: map[string]*papi.Output{"name": output(`predicates[0].data.name`)},
			},
			status:  papi.StatusPASS,
			outputs: map[string]any{"name": "widget"},
		},
		{
			name: "not-read-by-the-code",
			tenet: &papi.Tenet{
				Code: `outputs.name == "widget"`,
				Outputs: map[string]*papi.Output{
					"name":  output(`predicates[0].data.name`),
					"count": output(`size(predicates)`),
					"upper": output(`outputs.name + "!"`),
				},
			},
			status:  papi.StatusPASS,
			outputs: map[string]any{"name": "widget", "count": float64(1), "upper": "widget!"},
		},
		{
			name: "none-read-by-the-code",
			tenet: &papi.Tenet{
				Code:    `true`,
				Outputs: map[string]*papi.Output{"name": output(`predicates[0].data.name`)},
			},
			status:  papi.StatusPASS,
			outputs: map[string]any{"name": "widget"},
		},
		{
			// The verdict is that of the code. An output it did not read
			// and that cannot be evaluated is left out: it does not fail a
			// tenet that did not depend on it.
			name: "not-read-and-failing",
			tenet: &papi.Tenet{
				Code: `outputs.name == "widget"`,
				Outputs: map[string]*papi.Output{
					"name":    output(`predicates[0].data.name`),
					"missing": output(`predicates[0].data.nothing.here`),
				},
			},
			status:  papi.StatusPASS,
			outputs: map[string]any{"name": "widget"},
		},
		{
			name: "of-a-failing-tenet",
			tenet: &papi.Tenet{
				Code: `outputs.name == "gadget"`,
				Outputs: map[string]*papi.Output{
					"name":  output(`predicates[0].data.name`),
					"count": output(`size(predicates)`),
				},
			},
			status:  papi.StatusFAIL,
			outputs: map[string]any{"name": "widget", "count": float64(1)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, err := New()
			require.NoError(t, err)
			opts := options.Default

			tc.tenet.Id = "t"
			res, err := e.ExecTenet(t.Context(), &opts, tc.tenet, preds)
			require.NoError(t, err)
			require.Equal(t, tc.status, res.GetStatus())
			require.Equal(t, tc.outputs, res.GetOutput().AsMap())
		})
	}
}
