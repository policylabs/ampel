// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	papi "github.com/policylabs/policy/api/v1"
)

// claims are the controls a summary attestation claims for its subject.
type claims struct {
	// verified are the VSA's verifiedLevels or the SVR's properties
	verified []string
	// dependencies are the VSA's dependencyLevels. protojson encodes the
	// uint64 counts as strings.
	dependencies map[string]string
}

// emitClaims attests results in a summary format (vsa or svr) and returns
// the controls claimed.
func emitClaims(t *testing.T, format string, results papi.Results) claims {
	t.Helper()
	var buf bytes.Buffer
	if err := New().AttestTo(&buf, results, WithFormat(format)); err != nil {
		t.Fatalf("AttestTo %s: %v", format, err)
	}
	var got struct {
		Predicate struct {
			VerifiedLevels   []string          `json:"verifiedLevels"`
			DependencyLevels map[string]string `json:"dependencyLevels"`
			Properties       []string          `json:"properties"`
		} `json:"predicate"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshaling %s: %v\nbody: %s", format, err, buf.String())
	}
	if format == "svr" {
		return claims{verified: got.Predicate.Properties}
	}
	return claims{verified: got.Predicate.VerifiedLevels, dependencies: got.Predicate.DependencyLevels}
}

// withStatus returns the result with its status changed.
func withStatus(r *papi.Result, status string) *papi.Result {
	r.Status = status
	return r
}

// The summary attestations claim a control when everything bound to it
// passed, not when some policy bound to it did.
func TestSummaryFormats_ClaimPassedControls(t *testing.T) {
	const digest = "deadbeef"
	ctl := func(id, item string) *papi.Control {
		return &papi.Control{Framework: "FW", Id: id, Item: item}
	}
	set := func(results ...*papi.Result) *papi.ResultSet {
		rs := newResultSet(t, digest)
		rs.Results = results
		return rs
	}

	for _, tc := range []struct {
		name    string
		results papi.Results
		expect  []string
	}{
		{
			"every-policy-of-the-control-passed",
			set(resultWithControls(digest, ctl("A", "")), resultWithControls(digest, ctl("A", ""))),
			[]string{"FW_A"},
		},
		{
			"a-failed-policy-loses-the-control",
			set(
				resultWithControls(digest, ctl("A", ""), ctl("B", "")),
				withStatus(resultWithControls(digest, ctl("A", "")), papi.StatusFAIL),
			),
			[]string{"FW_B"},
		},
		{
			"a-softfailed-policy-loses-the-control",
			set(
				resultWithControls(digest, ctl("A", "")),
				withStatus(resultWithControls(digest, ctl("A", "")), papi.StatusSOFTFAIL),
			),
			[]string{},
		},
		{
			"a-skipped-policy-does-not",
			set(
				resultWithControls(digest, ctl("A", "")),
				withStatus(resultWithControls(digest, ctl("A", "")), papi.StatusSKIP),
			),
			[]string{"FW_A"},
		},
		{
			"a-failed-item-loses-the-control",
			set(
				resultWithControls(digest, ctl("A", "01")),
				withStatus(resultWithControls(digest, ctl("A", "02")), papi.StatusFAIL),
			),
			[]string{},
		},
		{
			"items-claim-their-control-once",
			set(resultWithControls(digest, ctl("A", "01")), resultWithControls(digest, ctl("A", "02"))),
			[]string{"FW_A"},
		},
		{
			"failed-policy-claims-nothing",
			withStatus(resultWithControls(digest, ctl("A", "")), papi.StatusFAIL),
			[]string{},
		},
		{
			"passed-policy",
			resultWithControls(digest, ctl("A", ""), ctl("B", "")),
			[]string{"FW_A", "FW_B"},
		},
	} {
		for _, format := range []string{"vsa", "svr"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				got := emitClaims(t, format, tc.results)
				if !slices.Equal(got.verified, tc.expect) && (len(got.verified) != 0 || len(tc.expect) != 0) {
					t.Errorf("claimed %v, want %v", got.verified, tc.expect)
				}
			})
		}
	}
}

// The summary the verifier recorded is the one read: the controls are not
// worked out again from the policies.
func TestSummaryFormats_ReadRecordedSummary(t *testing.T) {
	recorded := []*papi.FrameworkSummary{{
		Framework: &papi.FrameworkRef{Id: "FW"},
		Controls: []*papi.ControlSummary{
			{Control: &papi.Control{Framework: "FW", Id: "RECORDED"}, Status: papi.StatusPASS},
			{Control: &papi.Control{Framework: "FW", Id: "FAILED"}, Status: papi.StatusFAIL},
		},
	}}
	rs := newResultSet(t, "deadbeef")
	rs.Results = []*papi.Result{resultWithControls("deadbeef", &papi.Control{Framework: "FW", Id: "POLICY"})}
	rs.Compliance = recorded

	result := resultWithControls("deadbeef", &papi.Control{Framework: "FW", Id: "POLICY"})
	result.Compliance = recorded

	for name, results := range map[string]papi.Results{"set": rs, "result": result} {
		for _, format := range []string{"vsa", "svr"} {
			t.Run(name+"/"+format, func(t *testing.T) {
				got := emitClaims(t, format, results)
				if !slices.Equal(got.verified, []string{"FW_RECORDED"}) {
					t.Errorf("claimed %v, want the passed control of the recorded summary", got.verified)
				}
			})
		}
	}
}

// Attesting does not write a summary to results that have none.
func TestSummaryFormats_ResultsUntouched(t *testing.T) {
	rs := newResultSet(t, "deadbeef")
	rs.Results = []*papi.Result{resultWithControls("deadbeef", &papi.Control{Framework: "FW", Id: "A"})}
	result := resultWithControls("deadbeef", &papi.Control{Framework: "FW", Id: "A"})
	for _, format := range []string{"vsa", "svr"} {
		emitClaims(t, format, rs)
		emitClaims(t, format, result)
	}
	if rs.GetCompliance() != nil || rs.GetResults()[0].GetCompliance() != nil || result.GetCompliance() != nil {
		t.Error("attesting recorded a compliance summary in the results")
	}
}

// A VSA counts the dependencies verified at each level: one for each
// subject the set chained to whose controls passed, however many policies
// were evaluated on it.
func TestVSA_DependencyLevelsCountSubjects(t *testing.T) {
	ctl := func(id string) *papi.Control {
		return &papi.Control{Framework: "FW", Id: id}
	}
	rs := newResultSet(t, "deadbeef")
	rs.Results = []*papi.Result{
		resultWithControls("deadbeef", ctl("OWN")),
		// First dependency: two policies on one control, both passed
		resultWithControls("aaaa", ctl("A")),
		resultWithControls("aaaa", ctl("A")),
		// Second dependency: passed A, but one of its policies on B failed
		resultWithControls("bbbb", ctl("A"), ctl("B")),
		withStatus(resultWithControls("bbbb", ctl("B")), papi.StatusFAIL),
	}
	// The summary of the whole set does not tell the subjects apart, so it
	// is not what the levels are read from when the set chained.
	rs.SummarizeCompliance()

	got := emitClaims(t, "vsa", rs)
	if !slices.Equal(got.verified, []string{"FW_OWN"}) {
		t.Errorf("verifiedLevels = %v, want only the control of the set's subject", got.verified)
	}
	if len(got.dependencies) != 1 || got.dependencies["FW_A"] != "2" {
		t.Errorf("dependencyLevels = %v, want FW_A:2", got.dependencies)
	}
}
