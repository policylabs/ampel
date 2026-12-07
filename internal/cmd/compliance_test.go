// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	fwk "github.com/policylabs/compliance"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/ampel/pkg/attest"
)

const (
	complianceFramework = "../../pkg/compliance/testdata/framework.gemara.yaml"
	complianceDigest    = "ec5cbb4dfea31ebb0a69499dbdc77dc6655a9faac2c24183b0e4dfe378f98684"
)

// complianceResults writes the results attestation of policies that
// answered a status for controls of the test framework, and returns its
// path.
func complianceResults(t *testing.T, controls map[string]string) string {
	t.Helper()
	when := timestamppb.New(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	subject := &gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": complianceDigest}}
	set := &papi.ResultSet{Subject: subject, DateStart: when, DateEnd: when}
	for id, status := range controls {
		set.Results = append(set.Results, &papi.Result{
			Status:    status,
			Policy:    &papi.PolicyRef{Id: "policy-" + id},
			Meta:      &papi.Meta{Controls: []*papi.Control{{Framework: "TEST", Class: "AC", Id: id}}},
			Subject:   subject,
			DateStart: when, DateEnd: when,
		})
	}
	require.NoError(t, set.Assert())
	set.SummarizeCompliance()
	path := filepath.Join(t.TempDir(), "results.intoto.json")
	require.NoError(t, attest.New().AttestToFile(path, set))
	return path
}

func TestComplianceExitNonZero(t *testing.T) {
	t.Parallel()
	for status, expect := range map[string]bool{
		fwk.StatusPass:     false,
		fwk.StatusSoftFail: false,
		fwk.StatusFail:     true,
		// Nothing shows the subject meets the framework
		fwk.StatusNotEvaluated:  true,
		fwk.StatusNotApplicable: true,
	} {
		opts := newComplianceOptions()
		require.Equal(t, expect, opts.exitNonZero(status), status)
		opts.SetExitCode = false
		require.False(t, opts.exitNonZero(status), status)
	}
}

func TestComplianceValidate(t *testing.T) {
	t.Parallel()
	opts := newComplianceOptions()
	require.True(t, opts.AdmitUnverified, "results handed over by hand are read unsigned")
	err := opts.Validate()
	require.ErrorContains(t, err, "no framework")
	require.ErrorContains(t, err, "no subject")

	opts.Framework = complianceFramework
	opts.Subject = "sha256:" + complianceDigest
	require.NoError(t, opts.Validate())
}

func TestComplianceSubject(t *testing.T) {
	t.Parallel()
	opts := newComplianceOptions()
	opts.Subject = "sha256:" + complianceDigest
	subject, err := opts.SubjectDescriptor()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"sha256": complianceDigest}, subject.GetDigest())

	file := filepath.Join(t.TempDir(), "artifact")
	require.NoError(t, os.WriteFile(file, []byte("hello"), 0o600))
	opts.Subject = file
	subject, err = opts.SubjectDescriptor()
	require.NoError(t, err)
	require.Equal(t,
		"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", subject.GetDigest()["sha256"],
	)

	for _, bad := range []string{"sha256:abc", "no/such/file"} {
		opts.Subject = bad
		_, err = opts.SubjectDescriptor()
		require.Error(t, err, bad)
	}
}

func TestComplianceRun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		controls map[string]string
		mutate   func(*complianceOptions)
		status   string
		exit     bool
		output   []string
	}{
		{
			name:     "pass",
			controls: map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS},
			status:   fwk.StatusPass,
			output:   []string{"Test Framework v1", "● PASS", "2 checked: 2 PASS", "TEST-AC-01.01"},
		},
		{
			name:     "fail",
			controls: map[string]string{"01": papi.StatusPASS, "02": papi.StatusFAIL},
			status:   fwk.StatusFail, exit: true,
			output: []string{"● FAIL", "2 checked: 1 PASS, 1 FAIL"},
		},
		{
			name:     "softfail",
			controls: map[string]string{"01": papi.StatusPASS, "02": papi.StatusSOFTFAIL},
			status:   fwk.StatusSoftFail,
		},
		{
			name:     "missing-results",
			controls: map[string]string{"01": papi.StatusPASS},
			status:   fwk.StatusFail, exit: true,
			output: []string{"2 checked: 1 PASS, 1 NOT_EVALUATED"},
		},
		{
			name:     "missing-results-allowed",
			controls: map[string]string{"01": papi.StatusPASS},
			mutate:   func(o *complianceOptions) { o.AllowNotEvaluated = true },
			status:   fwk.StatusPass,
			output:   []string{"not every control"},
		},
		{
			name:     "skip",
			controls: map[string]string{"01": papi.StatusPASS},
			mutate:   func(o *complianceOptions) { o.Skip = []string{"TEST-AC-02"} },
			status:   fwk.StatusPass,
			output:   []string{"1 checked: 1 PASS, 1 SKIPPED"},
		},
		{
			name:     "profile",
			controls: map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS},
			mutate:   func(o *complianceOptions) { o.Profile = "basic" },
			status:   fwk.StatusPass,
			output:   []string{"Test Framework v1 (basic)"},
		},
		{
			// With a signer pinned the unsigned results are not read
			name:     "signer-pinned",
			controls: map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS},
			mutate: func(o *complianceOptions) {
				o.IdentityStrings = []string{"sigstore::https://accounts.example.com::ci@example.com"}
			},
			status: fwk.StatusFail, exit: true,
			output: []string{"Attestations not read: 1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := newComplianceOptions()
			opts.Framework = complianceFramework
			opts.Subject = "sha256:" + complianceDigest
			opts.ResultFiles = []string{complianceResults(t, tc.controls)}
			if tc.mutate != nil {
				tc.mutate(opts)
			}

			var out bytes.Buffer
			c := &cobra.Command{}
			c.SetOut(&out)
			c.SetContext(t.Context())
			status, err := opts.Run(c)
			require.NoError(t, err)
			require.Equal(t, tc.status, status.Report.Status)
			require.Equal(t, tc.exit, opts.exitNonZero(status.Report.Status))
			for _, line := range tc.output {
				require.Contains(t, out.String(), line)
			}
		})
	}
}

// The framework and the results are positional.
func TestComplianceCommand(t *testing.T) {
	t.Parallel()
	results := complianceResults(t, map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS})

	var out bytes.Buffer
	c := newComplianceCheckCommand()
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs([]string{"--subject", "sha256:" + complianceDigest, complianceFramework, results})
	require.NoError(t, c.ExecuteContext(t.Context()))
	require.Contains(t, out.String(), "● PASS")

	// No subject, no framework
	for _, args := range [][]string{{complianceFramework}, {"--subject", "sha256:" + complianceDigest}} {
		c = newComplianceCheckCommand()
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs(args)
		require.Error(t, c.ExecuteContext(t.Context()), strings.Join(args, " "))
	}
}

// The check is written as an attestation with --format vsa or svr.
func TestComplianceAttestationFormats(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, format string, controls map[string]string, mutate func(*complianceOptions)) (map[string]any, error) {
		t.Helper()
		opts := newComplianceOptions()
		opts.Framework = complianceFramework
		opts.Subject = "sha256:" + complianceDigest
		opts.ResultFiles = []string{complianceResults(t, controls)}
		opts.Format = format
		if mutate != nil {
			mutate(opts)
		}
		require.NoError(t, opts.Validate())

		var out bytes.Buffer
		c := &cobra.Command{}
		c.SetOut(&out)
		c.SetContext(t.Context())
		if _, err := opts.Run(c); err != nil {
			return nil, err
		}
		statement := map[string]any{}
		require.NoError(t, json.Unmarshal(out.Bytes(), &statement), out.String())
		predicate, ok := statement["predicate"].(map[string]any)
		require.True(t, ok)
		return predicate, nil
	}
	passed := map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS}

	t.Run("vsa", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "vsa", passed, nil)
		require.NoError(t, err)
		require.Equal(t, "PASSED", predicate["verificationResult"])
		require.Equal(t, []any{"TEST_AC_01", "TEST_AC_02", "TEST_FRAMEWORK"}, predicate["verifiedLevels"])
		// The results read are the input of the check
		require.Len(t, predicate["inputAttestations"], 1)
		// The framework is the policy
		policy, ok := predicate["policy"].(map[string]any)
		require.True(t, ok)
		require.NotEmpty(t, policy["digest"])
	})

	t.Run("vsa-profile", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "vsa", passed, func(o *complianceOptions) { o.Profile = "basic" })
		require.NoError(t, err)
		require.Contains(t, predicate["verifiedLevels"], "TEST_FRAMEWORK_BASIC")
	})

	t.Run("vsa-failed", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "vsa", map[string]string{"01": papi.StatusPASS, "02": papi.StatusFAIL}, nil)
		require.NoError(t, err)
		require.Equal(t, "FAILED", predicate["verificationResult"])
		require.Equal(t, []any{"TEST_AC_01"}, predicate["verifiedLevels"])
	})

	// With gaps allowed the controls are claimed, the framework is not
	t.Run("vsa-incomplete", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "vsa", map[string]string{"01": papi.StatusPASS},
			func(o *complianceOptions) { o.AllowNotEvaluated = true })
		require.NoError(t, err)
		require.Equal(t, "PASSED", predicate["verificationResult"])
		require.Equal(t, []any{"TEST_AC_01"}, predicate["verifiedLevels"])
	})

	t.Run("svr", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "svr", passed, nil)
		require.NoError(t, err)
		require.Equal(t, []any{"TEST_AC_01", "TEST_AC_02", "TEST_FRAMEWORK"}, predicate["properties"])
	})

	// Nothing evaluated fails the check, which is attested as failed
	t.Run("nothing-evaluated", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "vsa", map[string]string{}, nil)
		require.NoError(t, err)
		require.Equal(t, "FAILED", predicate["verificationResult"])
	})

	// When gaps are allowed there is no verdict to attest
	t.Run("nothing-evaluated-allowed", func(t *testing.T) {
		t.Parallel()
		_, err := run(t, "vsa", map[string]string{},
			func(o *complianceOptions) { o.AllowNotEvaluated = true })
		require.ErrorIs(t, err, attest.ErrNothingChecked)
	})

	t.Run("unknown-format", func(t *testing.T) {
		t.Parallel()
		for _, format := range []string{"html", "nope", ""} {
			opts := newComplianceOptions()
			opts.Framework = complianceFramework
			opts.Subject = "sha256:" + complianceDigest
			opts.Format = format
			require.Error(t, opts.Validate(), format)
		}
	})
}
