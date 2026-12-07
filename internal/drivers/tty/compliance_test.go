// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"testing"

	fwk "github.com/policylabs/compliance"
	"github.com/stretchr/testify/require"
)

func TestRenderCompliance(t *testing.T) {
	t.Parallel()
	evidence := func(source, status string) *fwk.Evidence {
		return &fwk.Evidence{Source: source, Status: status}
	}
	report := &fwk.Report{
		Framework: &fwk.Framework{ID: "test", Title: "Test Framework\n", Version: "v1"},
		Profile:   "basic",
		Subject:   &fwk.Subject{Name: "app.tar", Digest: map[string]string{"sha256": "abc123"}},
		Status:    fwk.StatusFail,
		Controls: []*fwk.ControlReport{
			{
				Control: &fwk.Control{ID: "AC-01", Title: "Use MFA\n"},
				Status:  fwk.StatusPass,
				Requirements: []*fwk.RequirementReport{
					{
						Requirement: &fwk.Requirement{ID: "AC-01.01"},
						Status:      fwk.StatusPass,
						Evidence:    []*fwk.Evidence{evidence("mfa-policy", fwk.StatusPass)},
					},
					{Requirement: &fwk.Requirement{ID: "AC-01.02"}, Status: fwk.StatusNotApplicable},
				},
			},
			{
				Control:  &fwk.Control{ID: "AC-02", Title: "Protect the main branch"},
				Status:   fwk.StatusFail,
				Evidence: []*fwk.Evidence{evidence("branch-policy", fwk.StatusFail)},
				Requirements: []*fwk.RequirementReport{
					{Requirement: &fwk.Requirement{ID: "AC-02.01"}, Status: fwk.StatusFail, Inherited: true},
				},
			},
			{
				Control: &fwk.Control{ID: "AC-03", Title: "Review changes"},
				Status:  fwk.StatusPartial,
				Requirements: []*fwk.RequirementReport{
					{
						Requirement: &fwk.Requirement{ID: "AC-03.01"},
						Status:      fwk.StatusFail,
						Evidence: []*fwk.Evidence{
							evidence("review-a", fwk.StatusPass), evidence("review-b", fwk.StatusFail),
						},
					},
					{Requirement: &fwk.Requirement{ID: "AC-03.02"}, Status: fwk.StatusNotEvaluated},
					{Requirement: &fwk.Requirement{ID: "AC-03.03"}, Status: fwk.StatusSkipped},
				},
			},
			{Control: &fwk.Control{ID: "AC-04", Title: "Retired"}, Status: fwk.StatusNotApplicable},
		},
	}

	var buf bytes.Buffer
	require.NoError(t, New().RenderCompliance(&buf, report))
	out := buf.String()
	for _, s := range []string{
		"Compliance Check",
		"Test Framework v1 (basic)",
		"app.tar", "sha256:abc123",
		"3 checked: 1 PASS, 1 FAIL, 1 PARTIAL",
		"AC-01", "Use MFA", "AC-01.01", "mfa-policy",
		"branch-policy", "as the control",
		"review-a PASS", "review-b FAIL",
		"no results",
		"left out of the check",
	} {
		require.Contains(t, out, s)
	}
	// What the check did not ask for is left out of the table
	require.NotContains(t, out, "AC-01.02")
	require.NotContains(t, out, "AC-04")

	require.Error(t, New().RenderCompliance(&buf, nil))
}

func TestRenderComplianceIncomplete(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	require.NoError(t, New().RenderCompliance(&buf, &fwk.Report{
		Framework: &fwk.Framework{ID: "test"},
		Status:    fwk.StatusPass,
	}))
	require.Contains(t, buf.String(), "not every control")
	require.Contains(t, buf.String(), "0 checked")
}
