// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	fwk "github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	checkDigest  = "6c3b5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a7980"
	inputDigestA = "aaaa5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a7980"
	inputDigestB = "bbbb5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a79806c3b5f1e2d4a7980"
)

// checkReport builds the report of a check of three controls: one passed,
// one in the status given and one the profile does not ask for.
func checkReport(status, second string, complete bool) *fwk.Report {
	assessments := func(digest string) []*fwk.Assessment {
		return []*fwk.Assessment{{Assessment: &v0.Assessment{
			Status: fwk.StatusPass,
			Source: &v0.Attestation{Attestation: &gointoto.ResourceDescriptor{
				Uri:    "file:results.json",
				Digest: map[string]string{"sha256": digest},
			}},
		}}}
	}
	return &fwk.Report{
		Framework: &fwk.Framework{
			ID: "test-framework",
			Definition: &fwk.Definition{
				URI:    "https://example.com/framework.yaml",
				Digest: map[string]string{"sha256": "ffff"},
			},
		},
		Profile:  "basic",
		Subject:  &fwk.Subject{Name: "app.tar", URI: "pkg:generic/app", Digest: map[string]string{"sha256": checkDigest}},
		Status:   status,
		Complete: complete,
		Controls: []*fwk.ControlReport{
			{
				Control:     &fwk.Control{ID: "TEST-AC-01"},
				Status:      fwk.StatusPass,
				Assessments: assessments(inputDigestA),
				Items: []*fwk.ItemReport{
					// The same attestation twice is one input
					{Item: &fwk.Item{ID: "TEST-AC-01.01"}, Status: fwk.StatusPass, Assessments: assessments(inputDigestA)},
					{Item: &fwk.Item{ID: "TEST-AC-01.02"}, Status: fwk.StatusPass, Assessments: assessments(inputDigestB)},
				},
			},
			{Control: &fwk.Control{ID: "TEST-AC-02"}, Status: second},
			{Control: &fwk.Control{ID: "TEST-AC-03"}, Status: fwk.StatusNotApplicable},
		},
	}
}

// attestCheck attests a report and returns the statement written.
func attestCheck(t *testing.T, report *fwk.Report, format string) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, New().AttestCheckTo(&buf, report, WithFormat(format)))
	statement := map[string]any{}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &statement))
	return statement
}

func TestAttestCheckVSA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		status   string
		second   string
		complete bool
		result   string
		levels   []any
	}{
		{
			name: "pass", status: fwk.StatusPass, second: fwk.StatusPass, complete: true,
			result: "PASSED", levels: []any{"TEST_AC_01", "TEST_AC_02", "TEST_FRAMEWORK_BASIC"},
		},
		{
			// A check that passed with controls left without evaluating
			// claims the controls, not the framework.
			name: "incomplete", status: fwk.StatusPass, second: fwk.StatusNotEvaluated,
			result: "PASSED", levels: []any{"TEST_AC_01"},
		},
		{
			name: "softfail", status: fwk.StatusSoftFail, second: fwk.StatusSoftFail, complete: true,
			result: "PASSED", levels: []any{"TEST_AC_01"},
		},
		{
			name: "fail", status: fwk.StatusFail, second: fwk.StatusFail, complete: true,
			result: "FAILED", levels: []any{"TEST_AC_01"},
		},
		{
			// All was to be evaluated and nothing was
			name: "nothing-evaluated", status: fwk.StatusNotEvaluated, second: fwk.StatusNotEvaluated,
			result: "FAILED", levels: []any{"TEST_AC_01"},
		},
		{
			// Not a pass, and a VSA has no other word for it
			name: "not-allowed-incomplete", status: fwk.StatusIncomplete, second: fwk.StatusNotEvaluated,
			result: "FAILED", levels: []any{"TEST_AC_01"},
		},
		{
			// All that was asked for passed, which is not the framework
			name: "excluded", status: fwk.StatusPass, second: fwk.StatusExcluded, complete: true,
			result: "PASSED", levels: []any{"TEST_AC_01"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			statement := attestCheck(t, checkReport(tc.status, tc.second, tc.complete), "vsa")
			require.Equal(t, "https://slsa.dev/verification_summary/v1", statement["predicateType"])

			subjects, ok := statement["subject"].([]any)
			require.True(t, ok)
			require.Len(t, subjects, 1)
			subject, ok := subjects[0].(map[string]any)
			require.True(t, ok)
			require.Equal(t, "app.tar", subject["name"])
			require.Equal(t, map[string]any{"sha256": checkDigest}, subject["digest"])

			predicate, ok := statement["predicate"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, tc.result, predicate["verificationResult"])
			require.Equal(t, tc.levels, predicate["verifiedLevels"])
			require.Equal(t, "pkg:generic/app", predicate["resourceUri"])
			require.NotEmpty(t, predicate["timeVerified"])
			require.Equal(t, map[string]any{"id": ampelVerifierID}, predicate["verifier"])
			require.Equal(t, map[string]any{
				"uri":    "https://example.com/framework.yaml",
				"digest": map[string]any{"sha256": "ffff"},
			}, predicate["policy"])
			require.Equal(t, []any{
				map[string]any{"uri": "file:results.json", "digest": map[string]any{"sha256": inputDigestA}},
				map[string]any{"uri": "file:results.json", "digest": map[string]any{"sha256": inputDigestB}},
			}, predicate["inputAttestations"])
			require.NotContains(t, predicate, "slsaVersion")
		})
	}
}

// A control that passed with one of its items left out is not claimed, and
// neither is its framework.
func TestAttestCheckExcludedItem(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"vsa", "svr"} {
		report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
		report.Controls[0].Items[1].Status = fwk.StatusExcluded
		predicate, ok := attestCheck(t, report, format)["predicate"].(map[string]any)
		require.True(t, ok)
		levels := predicate["verifiedLevels"]
		if format == "svr" {
			levels = predicate["properties"]
		}
		require.Equal(t, []any{"TEST_AC_02"}, levels, format)
	}
}

func TestAttestCheckSVR(t *testing.T) {
	t.Parallel()
	statement := attestCheck(t, checkReport(fwk.StatusPass, fwk.StatusPass, true), "svr")
	require.Equal(t, svrPredicateType, statement["predicateType"])

	predicate, ok := statement["predicate"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []any{"TEST_AC_01", "TEST_AC_02", "TEST_FRAMEWORK_BASIC"}, predicate["properties"])
	require.NotEmpty(t, predicate["timeCreated"])
	require.Equal(t, map[string]any{
		"id": ampelVerifierID,
		"policy": map[string]any{
			"uri":    "https://example.com/framework.yaml",
			"digest": map[string]any{"sha256": "ffff"},
		},
	}, predicate["verifier"])
}

// The definition of a framework put together from other documents, as an
// OSCAL profile is, lists them in the policy of an SVR. The policy of a
// VSA has nowhere to.
func TestAttestCheckImports(t *testing.T) {
	t.Parallel()
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	catalog := &fwk.Definition{
		URI:    "https://example.com/catalog.json",
		Digest: map[string]string{"sha256": "cccc"},
	}
	report.Framework.Definition.Imports = []*fwk.Definition{
		{
			URI:     "https://example.com/base.json",
			Digest:  map[string]string{"sha256": "bbbb"},
			Imports: []*fwk.Definition{catalog, {Digest: map[string]string{"sha256": "dddd"}}},
		},
		// Imported twice, listed once. One that says nothing is not.
		catalog,
		nil,
		{},
	}

	statement := attestCheck(t, report, "svr")
	predicate, ok := statement["predicate"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, map[string]any{
		"id": ampelVerifierID,
		"policy": map[string]any{
			"uri":    "https://example.com/framework.yaml",
			"digest": map[string]any{"sha256": "ffff"},
			"annotations": map[string]any{
				"imports": []any{
					map[string]any{"uri": "https://example.com/base.json", "digest": map[string]any{"sha256": "bbbb"}},
					map[string]any{"uri": "https://example.com/catalog.json", "digest": map[string]any{"sha256": "cccc"}},
					// A file has no URI
					map[string]any{"digest": map[string]any{"sha256": "dddd"}},
				},
			},
		},
	}, predicate["verifier"])

	statement = attestCheck(t, report, "vsa")
	predicate, ok = statement["predicate"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, map[string]any{
		"uri":    "https://example.com/framework.yaml",
		"digest": map[string]any{"sha256": "ffff"},
	}, predicate["policy"])
}

// The report of a check is attested in full: the predicate of the
// compliance library, with AMPEL as the checker.
func TestAttestCheckReport(t *testing.T) {
	t.Parallel()
	report := checkReport(fwk.StatusFail, fwk.StatusFail, false)
	statement := attestCheck(t, report, "report")
	require.Equal(t, "https://policylabs.dev/compliance/report/v0", statement["predicateType"])
	require.Equal(t, v0.PredicateType, statement["predicateType"])

	// The subject is that of the statement
	subjects, ok := statement["subject"].([]any)
	require.True(t, ok)
	require.Len(t, subjects, 1)
	require.Equal(t, map[string]any{
		"name": "app.tar", "uri": "pkg:generic/app", "digest": map[string]any{"sha256": checkDigest},
	}, subjects[0])

	data, err := json.Marshal(statement["predicate"])
	require.NoError(t, err)
	predicate := &v0.Report{}
	require.NoError(t, protojson.Unmarshal(data, predicate))

	require.Equal(t, ampelVerifierID, predicate.GetChecker().GetId())
	require.Equal(t, checkerVersion(), predicate.GetChecker().GetVersion())
	require.NotNil(t, predicate.GetTimeChecked())
	require.Equal(t, fwk.StatusFail, predicate.GetStatus())
	require.False(t, predicate.GetComplete())
	require.Equal(t, "basic", predicate.GetProfile())
	require.Equal(t, "test-framework", predicate.GetFramework().GetId())
	require.Equal(t, "https://example.com/framework.yaml", predicate.GetFramework().GetDefinition().GetUri())

	// Every control is in it, also what failed and what was not asked for
	require.Len(t, predicate.GetControls(), 3)
	require.Equal(t, fwk.StatusPass, predicate.GetControls()[0].GetStatus())
	require.Len(t, predicate.GetControls()[0].GetAssessments(), 1)
	require.Len(t, predicate.GetControls()[0].GetItems(), 2)
	require.Equal(t,
		map[string]string{"sha256": inputDigestB},
		predicate.GetControls()[0].GetItems()[1].GetAssessments()[0].GetSource().GetAttestation().GetDigest(),
	)
	require.Equal(t, fwk.StatusFail, predicate.GetControls()[1].GetStatus())
	require.Equal(t, fwk.StatusNotApplicable, predicate.GetControls()[2].GetStatus())

	// A check that evaluated nothing has no verdict, and still a report
	for _, status := range []string{fwk.StatusNotEvaluated, fwk.StatusNotApplicable} {
		statement := attestCheck(t, checkReport(status, status, false), "report")
		predicate, ok := statement["predicate"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, status, predicate["status"])
	}
}

func TestAttestCheckRefused(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	attester := New()

	// A check that evaluated nothing has no verdict to attest
	for _, status := range []string{fwk.StatusNotEvaluated, fwk.StatusNotApplicable, ""} {
		report := checkReport(status, status, false)
		report.Parameters = &v0.Parameters{AllowNotEvaluated: true}
		err := attester.AttestCheckTo(&buf, report, WithFormat("vsa"))
		require.ErrorIs(t, err, ErrNothingChecked, status)
	}

	// Only the report and the summaries
	for _, format := range []string{"ampel", "", "html"} {
		err := attester.AttestCheckTo(&buf, checkReport(fwk.StatusPass, fwk.StatusPass, true), WithFormat(format))
		require.ErrorIs(t, err, ErrCheckFormat, format)
	}

	// No report, no subject
	require.Error(t, attester.AttestCheckTo(&buf, nil, WithFormat("vsa")))
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	report.Subject = nil
	require.Error(t, attester.AttestCheckTo(&buf, report, WithFormat("vsa")))
	require.Error(t, attester.AttestCheckTo(&buf, report, WithFormat("report")))
	require.Empty(t, buf.String())
}

// A framework that does not say where it comes from is attested with an
// empty policy.
func TestAttestCheckNoSource(t *testing.T) {
	t.Parallel()
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	report.Framework.Definition = nil
	for _, format := range []string{"vsa", "svr"} {
		attestCheck(t, report, format)
	}
}

func TestFrameworkLabel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id, profile, expect string
	}{
		{"test-framework", "basic", "TEST_FRAMEWORK_BASIC"},
		{"test-framework", "", "TEST_FRAMEWORK"},
		{"OSPS.Baseline", "Maturity 1", "OSPS_BASELINE_MATURITY_1"},
		{" nist--800_53 ", "(high)", "NIST_800_53_HIGH"},
		{"", "basic", ""},
		{"---", "basic", ""},
	} {
		require.Equal(t, tc.expect, FrameworkLabel(&fwk.Framework{ID: tc.id}, tc.profile), tc.id)
	}
	require.Empty(t, FrameworkLabel(nil, "basic"))
}

// A SLSA control among the levels sets the version of SLSA of the VSA.
func TestAttestCheckSLSA(t *testing.T) {
	t.Parallel()
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	report.Controls[0].Control.ID = "SLSA-BUILD-LEVEL-3"
	statement := attestCheck(t, report, "vsa")
	predicate, ok := statement["predicate"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, slsaVersion, predicate["slsaVersion"])
}

// A signer wraps the attestation of the check in an envelope, as it does
// with the results.
func TestAttestCheckSigned(t *testing.T) {
	t.Parallel()
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	for _, format := range CheckFormats {
		var buf bytes.Buffer
		require.NoError(t, New(WithSigner(newKeySigner(t))).AttestCheckTo(&buf, report, WithFormat(format)))

		var env dsseEnvelope
		require.NoError(t, json.Unmarshal(buf.Bytes(), &env), format)
		require.Equal(t, "application/vnd.in-toto+json", env.PayloadType, format)
		require.NotEmpty(t, env.Payload, format)
		require.Len(t, env.Signatures, 1, format)
	}
}

func TestAttestCheckToFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "check.intoto.json")
	report := checkReport(fwk.StatusPass, fwk.StatusPass, true)
	require.NoError(t, New().AttestCheckToFile(path, report, WithFormat("vsa")))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	statement := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &statement))
	require.Equal(t, "https://slsa.dev/verification_summary/v1", statement["predicateType"])

	// A refused attestation leaves no file behind
	refused := filepath.Join(t.TempDir(), "refused.intoto.json")
	report = checkReport(fwk.StatusNotEvaluated, fwk.StatusNotEvaluated, false)
	report.Parameters = &v0.Parameters{AllowNotEvaluated: true}
	err = New().AttestCheckToFile(refused, report, WithFormat("vsa"))
	require.ErrorIs(t, err, ErrNothingChecked)
	require.NoFileExists(t, refused)
}
