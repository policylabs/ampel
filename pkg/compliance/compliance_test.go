// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	fwk "github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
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

// newChecker returns a checker with the collectors given.
func newChecker(t *testing.T, repos ...attestation.Repository) *Checker {
	t.Helper()
	c, err := New(WithCollectors(repos...))
	require.NoError(t, err)
	return c
}

// fakeRepository is a repository that returns the attestations it holds
// for any subject, and records the query it was asked with.
type fakeRepository struct {
	envelopes []attestation.Envelope
	err       error
	query     *attestation.Query
}

func (r *fakeRepository) Fetch(_ context.Context, opts attestation.FetchOptions) ([]attestation.Envelope, error) {
	r.query = opts.Query
	return r.envelopes, r.err
}

func (r *fakeRepository) FetchBySubject(
	_ context.Context, opts attestation.FetchOptions, _ []attestation.Subject,
) ([]attestation.Envelope, error) {
	r.query = opts.Query
	return r.envelopes, r.err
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
			status: fwk.StatusIncomplete,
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
			mutate: func(o *Options) { o.Exclude = []*v0.Exclusion{{Id: "TEST-AC-02", Reason: "not ours"}} },
			status: fwk.StatusPass,
			expect: map[string]string{"TEST-AC-01": fwk.StatusPass, "TEST-AC-02": fwk.StatusExcluded},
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
			status: fwk.StatusNotEvaluated,
			expect: map[string]string{"TEST-AC-01": fwk.StatusNotEvaluated, "TEST-AC-02": fwk.StatusNotEvaluated},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &Options{ResultFiles: tc.files(t), AdmitUnverified: true}
			if tc.mutate != nil {
				tc.mutate(opts)
			}
			status, err := newChecker(t).Check(t.Context(), opts, frameworkPath, subject)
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

	status, err := newChecker(t).Check(t.Context(), &Options{ResultFiles: []string{path}, AdmitUnverified: true}, frameworkPath, other)
	require.NoError(t, err)
	require.Equal(t, fwk.StatusNotEvaluated, statuses(status.Report)["TEST-AC-02"])
	require.Len(t, status.Report.OtherSubjects, 1)

	for _, none := range []attestation.Subject{nil, &gointoto.ResourceDescriptor{Name: "app"}} {
		_, err = newChecker(t).Check(t.Context(), &Options{}, frameworkPath, none)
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
			status, err := newChecker(t).Check(t.Context(), tc.opts(t), frameworkPath, subject)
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

	_, err := newChecker(t).Check(t.Context(), &Options{IdentityStrings: []string{"nonsense"}}, frameworkPath, subject)
	require.Error(t, err)
}

// What an assessment records of the signature is what was verified.
func TestAssessmentSignature(t *testing.T) {
	t.Parallel()
	path := attestTo(t, "ampel", policyResult("branches", papi.StatusPASS, "AC-02"))
	status, err := newChecker(t).Check(t.Context(), &Options{
		Results: []attestation.Envelope{parse(t, path, true)},
	}, frameworkPath, subject)
	require.NoError(t, err)

	assessments := status.Report.Controls[1].Assessments
	require.Len(t, assessments, 1)
	require.True(t, assessments[0].Verified())
	require.Equal(t, []string{signer.Principal()}, assessments[0].GetSource().GetSigners())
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

	status, err := newChecker(t).Check(t.Context(), &Options{
		ResultFiles: []string{path, results}, AdmitUnverified: true,
	}, frameworkPath, subject)
	require.NoError(t, err)
	require.Len(t, status.Rejected, 1)
	require.Equal(t, ReasonNotResults, status.Rejected[0].Reason)
	require.Equal(t, "https://example.com/other/v1", status.Rejected[0].Attestation.PredicateType)
	require.Equal(t, fwk.StatusPass, statuses(status.Report)["TEST-AC-02"])
}

// The assessments a check was made from come with it, to make another
// report without reading the results again, and can be collected with no
// framework at all.
func TestCollect(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "other.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "app", "digest": {"sha256": "aaaa"}}],
  "predicateType": "https://example.com/other/v1",
  "predicate": {"hello": "world"}
}`), 0o600))
	opts := &Options{
		ResultFiles: []string{path, attestTo(t, "ampel",
			policyResult("mfa", papi.StatusPASS, "AC-01.01"),
			policyResult("branches", papi.StatusFAIL, "AC-02"),
		)},
		AdmitUnverified: true,
	}

	assessments, rejected, err := newChecker(t).Collect(t.Context(), opts, subject)
	require.NoError(t, err)
	require.Len(t, assessments, 2)
	require.Equal(t, "mfa", assessments[0].GetPolicy().GetName())
	require.Equal(t, "branches", assessments[1].GetPolicy().GetName())
	require.Len(t, rejected, 1)
	require.Equal(t, ReasonNotResults, rejected[0].Reason)

	status, err := newChecker(t).Check(t.Context(), opts, frameworkPath, subject)
	require.NoError(t, err)
	require.Len(t, status.Assessments, 2)
	require.Len(t, status.Rejected, 1)

	// Another report from the same assessments is the same report
	again, err := fwk.Check(status.Report.Framework, status.Assessments, &fwk.Options{Subject: status.Report.Subject})
	require.NoError(t, err)
	require.Equal(t, statuses(status.Report), statuses(again))
	require.Equal(t, status.Report.Status, again.Status)

	_, _, err = newChecker(t).Collect(t.Context(), opts, nil)
	require.ErrorIs(t, err, ErrNoSubject)
	assessments, rejected, err = newChecker(t).Collect(t.Context(), nil, subject)
	require.NoError(t, err)
	require.Empty(t, assessments)
	require.Empty(t, rejected)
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
		status, err := newChecker(t).Check(t.Context(), opts, frameworkPath, subject)
		require.NoError(t, err)
		return status.Report
	}

	// Nothing ties "mine" to the framework
	report := check(func(*Options) {})
	require.Equal(t, fwk.StatusNotEvaluated, statuses(report)["TEST-AC-02"])
	require.Len(t, report.Unmatched, 1)

	report = check(func(o *Options) { o.FrameworkURI = uri })
	require.Equal(t, fwk.StatusPass, statuses(report)["TEST-AC-02"])
	require.Equal(t, uri, report.Framework.Definition.URI)

	// Nor does an alias the caller declares: the file has no URI to tell
	// it from the definition the results name, so the alias stands
	report = check(func(o *Options) { o.FrameworkIDs = []string{"mine"} })
	require.Equal(t, fwk.StatusPass, statuses(report)["TEST-AC-02"])

	report = check(func(o *Options) { o.Profile = "strict"; o.FrameworkURI = uri })
	require.Equal(t, "strict", report.Profile)

	_, err := newChecker(t).Check(t.Context(), &Options{Profile: "nope"}, frameworkPath, subject)
	require.ErrorIs(t, err, fwk.ErrUnknownProfile)
	_, err = newChecker(t).Check(t.Context(), &Options{}, "testdata/missing.yaml", subject)
	require.Error(t, err)

	// A framework already loaded
	framework, err := loader.Load(t.Context(), frameworkPath)
	require.NoError(t, err)
	status, err := newChecker(t).CheckFramework(t.Context(), nil, framework, subject)
	require.NoError(t, err)
	require.Equal(t, fwk.StatusNotEvaluated, status.Report.Status)
	_, err = newChecker(t).CheckFramework(t.Context(), nil, nil, subject)
	require.Error(t, err)
}

// Results are fetched from the collectors by the subject of the check.
func TestCheckCollectors(t *testing.T) {
	t.Parallel()
	passed := func(t *testing.T, id string) string {
		t.Helper()
		return attestTo(t, "ampel", policyResult("policy-"+id, papi.StatusPASS, "AC-"+id))
	}

	t.Run("fetched", func(t *testing.T) {
		t.Parallel()
		repo := &fakeRepository{envelopes: []attestation.Envelope{
			parse(t, passed(t, "01"), true), parse(t, passed(t, "02"), true),
		}}
		status, err := newChecker(t, repo).Check(t.Context(), &Options{}, frameworkPath, subject)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusPass, status.Report.Status)
		require.Empty(t, status.Rejected)
		// The collectors are asked for results only
		require.NotNil(t, repo.query)
		require.Len(t, repo.query.Filters, 1)
	})

	// Results handed over and results fetched are read together
	t.Run("fetched-and-handed", func(t *testing.T) {
		t.Parallel()
		repo := &fakeRepository{envelopes: []attestation.Envelope{parse(t, passed(t, "01"), true)}}
		status, err := newChecker(t, repo).Check(t.Context(), &Options{
			ResultFiles: []string{passed(t, "02")}, AdmitUnverified: true,
		}, frameworkPath, subject)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusPass, status.Report.Status)
	})

	// Admitting unverified results is for those handed over: what is
	// fetched is not read without a verified signature.
	t.Run("fetched-unverified", func(t *testing.T) {
		t.Parallel()
		repo := &fakeRepository{envelopes: []attestation.Envelope{
			parse(t, passed(t, "01"), true), parse(t, passed(t, "02"), false),
		}}
		status, err := newChecker(t, repo).Check(
			t.Context(), &Options{AdmitUnverified: true}, frameworkPath, subject,
		)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusIncomplete, status.Report.Status)
		require.Equal(t, fwk.StatusNotEvaluated, statuses(status.Report)["TEST-AC-02"])
		require.Len(t, status.Rejected, 1)
		require.Equal(t, ReasonUnverified, status.Rejected[0].Reason)
	})

	// With identities pinned the signer of what is fetched has to match
	t.Run("fetched-identity", func(t *testing.T) {
		t.Parallel()
		repo := &fakeRepository{envelopes: []attestation.Envelope{
			parse(t, passed(t, "01"), true), parse(t, passed(t, "02"), true),
		}}
		another := &sapi.Identity{
			Sigstore: &sapi.IdentitySigstore{Issuer: "https://accounts.example.com", Identity: "eve@example.com"},
		}
		status, err := newChecker(t, repo).Check(
			t.Context(), &Options{IdentityStrings: []string{another.Spec()}}, frameworkPath, subject,
		)
		require.NoError(t, err)
		require.Len(t, status.Rejected, 2)
		require.Equal(t, ReasonIdentity, status.Rejected[0].Reason)
	})

	// A repository holds more than results about a subject: the rest is
	// left aside and not reported as rejected.
	t.Run("not-results", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "other.json")
		require.NoError(t, os.WriteFile(path, []byte(`{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "app", "digest": {"sha256": "aaaa"}}],
  "predicateType": "https://example.com/other/v1",
  "predicate": {"hello": "world"}
}`), 0o600))
		other := parse(t, path, true)
		repo := &fakeRepository{envelopes: []attestation.Envelope{
			other, parse(t, passed(t, "01"), true), parse(t, passed(t, "02"), true),
		}}
		status, err := newChecker(t, repo).Check(t.Context(), &Options{}, frameworkPath, subject)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusPass, status.Report.Status)
		require.Empty(t, status.Rejected)
	})

	t.Run("fetch-error", func(t *testing.T) {
		t.Parallel()
		repo := &fakeRepository{err: errors.New("repository down")}
		_, err := newChecker(t, repo).Check(t.Context(), &Options{}, frameworkPath, subject)
		require.ErrorContains(t, err, "repository down")
	})

	t.Run("bad-init", func(t *testing.T) {
		t.Parallel()
		_, err := New(WithCollectorInits("nonsense:spec"))
		require.Error(t, err)
	})
}
