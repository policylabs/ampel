// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	fwk "github.com/policylabs/compliance"
	"github.com/policylabs/compliance/loader"
	papi "github.com/policylabs/policy/api/v1"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/ampel/pkg/attest"
)

const frameworkPath = "testdata/framework.gemara.yaml"

var (
	evaluated = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	subject = &gointoto.ResourceDescriptor{
		Name: "app", Digest: map[string]string{"sha256": "aaaa"},
	}

	signer = &sapi.Identity{
		Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "ci@example.com"},
	}
)

// policyResult is the result of a policy bound to controls of the TEST
// framework, written "AC-01" or "AC-01.02".
func policyResult(id, status string, controls ...string) *papi.Result {
	meta := &papi.Meta{}
	for _, c := range controls {
		control := &papi.Control{Framework: "TEST", Class: c[:2], Id: c[3:5]}
		if len(c) > 5 {
			control.Item = c[6:]
		}
		meta.Controls = append(meta.Controls, control)
	}
	return &papi.Result{
		Status:    status,
		Policy:    &papi.PolicyRef{Id: id},
		Meta:      meta,
		Subject:   subject,
		DateStart: timestamppb.New(evaluated),
		DateEnd:   timestamppb.New(evaluated),
	}
}

// attestTo writes results to a file in a format, as the verifier attests
// them, and returns its path.
func attestTo(t *testing.T, format string, results ...*papi.Result) string {
	t.Helper()
	set := &papi.ResultSet{
		Subject:   subject,
		Results:   results,
		DateStart: timestamppb.New(evaluated),
		DateEnd:   timestamppb.New(evaluated),
	}
	require.NoError(t, set.Assert())
	set.SummarizeCompliance()
	path := filepath.Join(t.TempDir(), "results."+format+".json")
	require.NoError(t, attest.New().AttestToFile(path, set, attest.WithFormat(format)))
	return path
}

// verifiedEnvelope is a parsed attestation whose signature verifies, as
// signed by the test signer, or does not.
type verifiedEnvelope struct {
	attestation.Envelope
	verified bool
}

func (e *verifiedEnvelope) Verify(...any) error { return nil }

func (e *verifiedEnvelope) GetVerification() attestation.Verification {
	return &sapi.Verification{Signature: &sapi.SignatureVerification{
		Verified: e.verified, Identities: []*sapi.Identity{signer},
	}}
}

// parse returns the attestation in a file as signed, or as carrying a
// signature that does not verify.
func parse(t *testing.T, path string, verified bool) attestation.Envelope {
	t.Helper()
	envelopes, err := envelope.Parsers.ParseFiles([]string{path})
	require.NoError(t, err)
	require.Len(t, envelopes, 1)
	return &verifiedEnvelope{Envelope: envelopes[0], verified: verified}
}

// statuses flattens a report to the status of each control.
func statuses(report *fwk.Report) map[string]string {
	ret := map[string]string{}
	for _, c := range report.Controls {
		ret[c.Control.ID] = c.Status
	}
	return ret
}

// A check of results handed over by hand, in each of the formats the
// verifier attests them in.
func TestCheck(t *testing.T) {
	t.Parallel()
	all := []*papi.Result{
		policyResult("mfa", papi.StatusPASS, "AC-01.01"),
		policyResult("strong-mfa", papi.StatusPASS, "AC-01.02"),
		policyResult("branches", papi.StatusPASS, "AC-02"),
	}

	for _, tc := range []struct {
		name    string
		files   func(t *testing.T) []string
		mutate  func(*Options)
		status  string
		expect  map[string]string
		partial bool
	}{
		{
			name:   "ampel-results",
			files:  func(t *testing.T) []string { return []string{attestTo(t, "ampel", all...)} },
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusPass},
		},
		{
			name: "several-files",
			files: func(t *testing.T) []string {
				return []string{attestTo(t, "ampel", all[0], all[1]), attestTo(t, "ampel", all[2])}
			},
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusPass},
		},
		{
			name: "a-failure",
			files: func(t *testing.T) []string {
				return []string{attestTo(t, "ampel",
					all[0], policyResult("strong-mfa", papi.StatusFAIL, "AC-01.02"), all[2],
				)}
			},
			status: fwk.StatusFail,
			expect: map[string]string{"TEST-AC-01": fwk.StatusFail, "TEST-AC-02": fwk.StatusPass},
		},
		{
			// The failure is outside of the profile
			name: "profile",
			files: func(t *testing.T) []string {
				return []string{attestTo(t, "ampel",
					all[0], policyResult("strong-mfa", papi.StatusFAIL, "AC-01.02"), all[2],
				)}
			},
			mutate: func(o *Options) { o.Profile = "basic" },
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusPass},
		},
		{
			name:   "missing-evidence",
			files:  func(t *testing.T) []string { return []string{attestTo(t, "ampel", all[0], all[1])} },
			status: fwk.StatusFail,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusNotEvaluated},
		},
		{
			name:   "missing-evidence-allowed",
			files:  func(t *testing.T) []string { return []string{attestTo(t, "ampel", all[0], all[1])} },
			mutate: func(o *Options) { o.AllowNotEvaluated = true },
			status: fwk.StatusPass, partial: true,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusNotEvaluated},
		},
		{
			name:   "skipped-control",
			files:  func(t *testing.T) []string { return []string{attestTo(t, "ampel", all[0], all[1])} },
			mutate: func(o *Options) { o.Skip = []string{"TEST-AC-02"} },
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusSkipped},
		},
		{
			// The summaries name whole controls
			name: "vsa",
			files: func(t *testing.T) []string {
				return []string{attestTo(t, "vsa", policyResult("mfa", papi.StatusPASS, "AC-01"), all[2])}
			},
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusPass},
		},
		{
			name: "svr-and-results",
			files: func(t *testing.T) []string {
				return []string{attestTo(t, "svr", all[2]), attestTo(t, "ampel", all[0], all[1])}
			},
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusPass},
		},
		{
			name:   "no-results",
			files:  func(*testing.T) []string { return nil },
			status: fwk.StatusFail,
			expect: map[string]string{"TEST-AC-01": fwk.StatusNotEvaluated, "TEST-AC-02": fwk.StatusNotEvaluated},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &Options{ResultFiles: tc.files(t), AdmitUnverified: true}
			if tc.mutate != nil {
				tc.mutate(opts)
			}
			status, err := New().Check(t.Context(), opts, frameworkPath, subject)
			require.NoError(t, err)
			require.Empty(t, status.Rejected)
			require.Equal(t, tc.status, status.Report.Status)
			require.Equal(t, tc.expect, statuses(status.Report))
			require.Equal(t, !tc.partial && tc.name != "missing-evidence" && tc.name != "no-results", status.Report.Complete)
			require.Empty(t, status.Report.Unmatched)
			require.Equal(t, "app", status.Report.Subject.Name)
		})
	}
}

// Results on another subject say nothing of the one checked.
func TestCheckSubject(t *testing.T) {
	t.Parallel()
	path := attestTo(t, "ampel", policyResult("branches", papi.StatusPASS, "AC-02"))
	other := &gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": "bbbb"}}

	status, err := New().Check(t.Context(), &Options{ResultFiles: []string{path}, AdmitUnverified: true}, frameworkPath, other)
	require.NoError(t, err)
	require.Equal(t, fwk.StatusNotEvaluated, statuses(status.Report)["TEST-AC-02"])
	require.Len(t, status.Report.OtherSubjects, 1)

	for _, none := range []attestation.Subject{nil, &gointoto.ResourceDescriptor{Name: "app"}} {
		_, err = New().Check(t.Context(), &Options{}, frameworkPath, none)
		require.ErrorIs(t, err, ErrNoSubject)
	}
}

// The signature gates are those of the verifier.
func TestAdmission(t *testing.T) {
	t.Parallel()
	path := attestTo(t, "ampel", policyResult("branches", papi.StatusPASS, "AC-02"))
	another := &sapi.Identity{
		Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "eve@example.com"},
	}

	for _, tc := range []struct {
		name     string
		opts     func(t *testing.T) *Options
		rejected string
	}{
		{
			"unsigned-file-rejected-by-default",
			func(*testing.T) *Options { return &Options{ResultFiles: []string{path}} },
			ReasonUnverified,
		},
		{
			"unsigned-file-admitted",
			func(*testing.T) *Options { return &Options{ResultFiles: []string{path}, AdmitUnverified: true} },
			"",
		},
		{
			"unsigned-never-admitted-with-identities",
			func(*testing.T) *Options {
				return &Options{
					ResultFiles: []string{path}, AdmitUnverified: true, IdentityStrings: []string{signer.Spec()},
				}
			},
			ReasonUnverified,
		},
		{
			"signed",
			func(t *testing.T) *Options {
				return &Options{Results: []attestation.Envelope{parse(t, path, true)}}
			},
			"",
		},
		{
			"signed-by-an-accepted-identity",
			func(t *testing.T) *Options {
				return &Options{
					Results:         []attestation.Envelope{parse(t, path, true)},
					IdentityStrings: []string{another.Spec(), signer.Spec()},
				}
			},
			"",
		},
		{
			"signed-by-another-identity",
			func(t *testing.T) *Options {
				return &Options{
					Results:         []attestation.Envelope{parse(t, path, true)},
					IdentityStrings: []string{another.Spec()},
				}
			},
			ReasonIdentity,
		},
		{
			"signature-does-not-verify",
			func(t *testing.T) *Options {
				return &Options{Results: []attestation.Envelope{parse(t, path, false)}}
			},
			ReasonUnverified,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			status, err := New().Check(t.Context(), tc.opts(t), frameworkPath, subject)
			require.NoError(t, err)
			if tc.rejected == "" {
				require.Empty(t, status.Rejected)
				require.Equal(t, fwk.StatusPass, statuses(status.Report)["TEST-AC-02"])
				return
			}
			require.Len(t, status.Rejected, 1)
			require.Equal(t, tc.rejected, status.Rejected[0].Reason)
			require.Equal(t, "https://carabiner.dev/ampel/resultset/v0", status.Rejected[0].Attestation.PredicateType)
			require.Equal(t, fwk.StatusNotEvaluated, statuses(status.Report)["TEST-AC-02"])
		})
	}

	_, err := New().Check(t.Context(), &Options{IdentityStrings: []string{"nonsense"}}, frameworkPath, subject)
	require.Error(t, err)
}

// What the evidence records of the signature is what was verified.
func TestEvidenceSignature(t *testing.T) {
	t.Parallel()
	path := attestTo(t, "ampel", policyResult("branches", papi.StatusPASS, "AC-02"))
	status, err := New().Check(t.Context(), &Options{
		Results: []attestation.Envelope{parse(t, path, true)},
	}, frameworkPath, subject)
	require.NoError(t, err)

	evidence := status.Report.Controls[1].Evidence
	require.Len(t, evidence, 1)
	require.True(t, evidence[0].Attestation.Verified)
	require.Equal(t, []string{signer.Principal()}, evidence[0].Attestation.Signers)
}

// Attestations of anything else are set aside, not an error.
func TestNotResults(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "other.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "app", "digest": {"sha256": "aaaa"}}],
  "predicateType": "https://example.com/other/v1",
  "predicate": {"hello": "world"}
}`), 0o600))
	results := attestTo(t, "ampel", policyResult("branches", papi.StatusPASS, "AC-02"))

	status, err := New().Check(t.Context(), &Options{
		ResultFiles: []string{path, results}, AdmitUnverified: true,
	}, frameworkPath, subject)
	require.NoError(t, err)
	require.Len(t, status.Rejected, 1)
	require.Equal(t, ReasonNotResults, status.Rejected[0].Reason)
	require.Equal(t, "https://example.com/other/v1", status.Rejected[0].Attestation.PredicateType)
	require.Equal(t, fwk.StatusPass, statuses(status.Report)["TEST-AC-02"])
}

// A framework read from a file is given its URI to meet results that
// declare the definition of theirs.
func TestFrameworkOptions(t *testing.T) {
	t.Parallel()
	const uri = "https://example.com/test-framework.yaml"
	result := &papi.Result{
		Status: papi.StatusPASS,
		Policy: &papi.PolicyRef{Id: "branches"},
		Meta: &papi.Meta{
			Controls: []*papi.Control{{Framework: "mine", Class: "TEST-AC", Id: "02"}},
		},
		Subject:   subject,
		DateStart: timestamppb.New(evaluated),
		DateEnd:   timestamppb.New(evaluated),
	}
	set := &papi.ResultSet{
		Subject:   subject,
		Results:   []*papi.Result{result},
		DateStart: timestamppb.New(evaluated),
		DateEnd:   timestamppb.New(evaluated),
		Meta: &papi.PolicySetMeta{Frameworks: []*papi.FrameworkRef{
			{Id: "mine", Definition: &gointoto.ResourceDescriptor{Uri: uri}},
		}},
	}
	require.NoError(t, set.Assert())
	set.SummarizeCompliance()
	path := filepath.Join(t.TempDir(), "results.json")
	require.NoError(t, attest.New().AttestToFile(path, set))
	check := func(mutate func(*Options)) *fwk.Report {
		opts := &Options{ResultFiles: []string{path}, AdmitUnverified: true}
		mutate(opts)
		status, err := New().Check(t.Context(), opts, frameworkPath, subject)
		require.NoError(t, err)
		return status.Report
	}

	// Nothing ties "mine" to the framework
	report := check(func(*Options) {})
	require.Equal(t, fwk.StatusNotEvaluated, statuses(report)["TEST-AC-02"])
	require.Len(t, report.Unmatched, 1)

	report = check(func(o *Options) { o.FrameworkURI = uri })
	require.Equal(t, fwk.StatusPass, statuses(report)["TEST-AC-02"])
	require.Equal(t, uri, report.Framework.Source.URI)

	// Nor does an alias the caller declares: the file has no URI to tell
	// it from the definition the results name, so the alias stands
	report = check(func(o *Options) { o.FrameworkIDs = []string{"mine"} })
	require.Equal(t, fwk.StatusPass, statuses(report)["TEST-AC-02"])

	report = check(func(o *Options) { o.Profile = "strict"; o.FrameworkURI = uri })
	require.Equal(t, "strict", report.Profile)

	_, err := New().Check(t.Context(), &Options{Profile: "nope"}, frameworkPath, subject)
	require.ErrorIs(t, err, fwk.ErrUnknownProfile)
	_, err = New().Check(t.Context(), &Options{}, "testdata/missing.yaml", subject)
	require.Error(t, err)

	// A framework already loaded
	framework, err := loader.Load(t.Context(), frameworkPath)
	require.NoError(t, err)
	status, err := New().CheckFramework(t.Context(), nil, framework, subject)
	require.NoError(t, err)
	require.Equal(t, fwk.StatusFail, status.Report.Status)
	_, err = New().CheckFramework(t.Context(), nil, nil, subject)
	require.Error(t, err)
}
