// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gointoto "github.com/in-toto/attestation/go/v1"
	fwk "github.com/policylabs/compliance"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/signer"
	signerOpts "github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/ampel/pkg/attest"
	"github.com/policylabs/ampel/pkg/compliance"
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
		fwk.StatusIncomplete:    true,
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

	opts.Exclusions = []string{":no control"}
	require.ErrorContains(t, opts.Validate(), "invalid exclusion")
}

// A reason can have commas and colons of its own.
func TestComplianceExclusions(t *testing.T) {
	t.Parallel()
	opts := newComplianceOptions()
	cmd := &cobra.Command{}
	opts.AddFlags(cmd)
	require.NoError(t, cmd.ParseFlags([]string{
		"--exclude", "AC-01,AC-02", "--exclude", "AC-03, AC-04.01 : no tool, a:b", "--exclude", "AC-05",
	}))
	got, err := parseExclusions(opts.Exclusions)
	require.NoError(t, err)
	pairs := make([][2]string, 0, len(got))
	for _, e := range got {
		pairs = append(pairs, [2]string{e.GetId(), e.GetReason()})
	}
	require.Equal(t, [][2]string{
		{"AC-01", ""}, {"AC-02", ""}, {"AC-03", "no tool, a:b"}, {"AC-04.01", "no tool, a:b"}, {"AC-05", ""},
	}, pairs)

	for _, bad := range []string{"", ":why", "AC-01,,AC-02"} {
		_, err := parseExclusions([]string{bad})
		require.ErrorContains(t, err, "invalid exclusion", bad)
	}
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
			status:   fwk.StatusIncomplete, exit: true,
			output: []string{"◐ INCOMPLETE", "2 checked: 1 PASS, 1 NOT_EVALUATED"},
		},
		{
			name:     "missing-results-allowed",
			controls: map[string]string{"01": papi.StatusPASS},
			mutate:   func(o *complianceOptions) { o.AllowNotEvaluated = true },
			status:   fwk.StatusPass,
			output:   []string{"not every control"},
		},
		{
			name:     "exclude",
			controls: map[string]string{"01": papi.StatusPASS},
			mutate:   func(o *complianceOptions) { o.Exclusions = []string{"TEST-AC-02:Not ours, yet"} },
			status:   fwk.StatusPass,
			output:   []string{"1 checked: 1 PASS, 1 EXCLUDED", "left out of the check: Not ours, yet"},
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
			status: fwk.StatusNotEvaluated, exit: true,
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

	// The report tells of every control, and of a check with no verdict
	t.Run("report", func(t *testing.T) {
		t.Parallel()
		predicate, err := run(t, "report", map[string]string{"01": papi.StatusPASS, "02": papi.StatusFAIL}, nil)
		require.NoError(t, err)
		require.Equal(t, "FAIL", predicate["status"])
		require.Len(t, predicate["controls"], 2)

		predicate, err = run(t, "report", map[string]string{},
			func(o *complianceOptions) { o.AllowNotEvaluated = true })
		require.NoError(t, err)
		require.Equal(t, "NOT_EVALUATED", predicate["status"])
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

// The attestation of the check is written to a file next to the table,
// signed when asked to.
func TestComplianceAttestCheck(t *testing.T) {
	t.Parallel()
	passed := map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS}
	newOpts := func(t *testing.T, controls map[string]string) *complianceOptions {
		t.Helper()
		opts := newComplianceOptions()
		opts.Framework = complianceFramework
		opts.Subject = "sha256:" + complianceDigest
		opts.ResultFiles = []string{complianceResults(t, controls)}
		opts.AttestCheck = true
		opts.AttestationPath = filepath.Join(t.TempDir(), "check.intoto.json")
		return opts
	}
	run := func(t *testing.T, opts *complianceOptions) (string, error) {
		t.Helper()
		require.NoError(t, opts.Validate())
		var out bytes.Buffer
		c := &cobra.Command{}
		c.SetOut(&out)
		c.SetContext(t.Context())
		_, err := opts.Run(c)
		return out.String(), err
	}

	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		opts := newComplianceOptions()
		require.False(t, opts.AttestCheck)
		require.Equal(t, "vsa", opts.AttestFormat)
		require.Equal(t, "compliance.intoto.json", opts.AttestationPath)
	})

	t.Run("table-and-file", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, passed)
		out, err := run(t, opts)
		require.NoError(t, err)
		require.Contains(t, out, "Compliance Check")

		data, err := os.ReadFile(opts.AttestationPath)
		require.NoError(t, err)
		statement := map[string]any{}
		require.NoError(t, json.Unmarshal(data, &statement))
		require.Equal(t, "https://slsa.dev/verification_summary/v1", statement["predicateType"])
	})

	t.Run("svr-file", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, passed)
		opts.AttestFormat = "svr"
		_, err := run(t, opts)
		require.NoError(t, err)

		data, err := os.ReadFile(opts.AttestationPath)
		require.NoError(t, err)
		require.Contains(t, string(data), "https://in-toto.io/attestation/svr/v0.1")
	})

	// The table is written, the attestation is refused and no file is left
	t.Run("nothing-to-attest", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, map[string]string{})
		opts.AllowNotEvaluated = true
		out, err := run(t, opts)
		require.ErrorIs(t, err, attest.ErrNothingChecked)
		require.Contains(t, out, "NOT_EVALUATED")
		require.NoFileExists(t, opts.AttestationPath)
	})

	// The signer signs the file and the attestation on the output
	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, passed)
		opts.Format = "svr"
		opts.Sign = true
		opts.SignerSet.Keys.PrivateKeyPaths = []string{compliancePrivateKey(t)}
		out, err := run(t, opts)
		require.NoError(t, err)

		data, err := os.ReadFile(opts.AttestationPath)
		require.NoError(t, err)
		for name, signed := range map[string]string{"output": out, "file": string(data)} {
			envelope := map[string]any{}
			require.NoError(t, json.Unmarshal([]byte(signed), &envelope), name)
			require.Equal(t, "application/vnd.in-toto+json", envelope["payloadType"], name)
			require.Len(t, envelope["signatures"], 1, name)
		}
	})

	t.Run("validate", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, passed)
		opts.AttestFormat = "ampel"
		require.ErrorContains(t, opts.Validate(), "invalid attestation format")

		opts = newOpts(t, passed)
		opts.AttestationPath = ""
		require.ErrorContains(t, opts.Validate(), "--results-path")

		// Nothing to sign
		opts = newOpts(t, passed)
		opts.AttestCheck = false
		opts.Sign = true
		opts.SignerSet.Keys.PrivateKeyPaths = []string{compliancePrivateKey(t)}
		require.ErrorContains(t, opts.Validate(), "nothing to sign")

		// The format of a file not written is not checked
		opts = newOpts(t, passed)
		opts.AttestCheck = false
		opts.AttestFormat = "ampel"
		require.NoError(t, opts.Validate())
	})
}

// The attestation of a check is pushed to repositories that store
// attestations: the one written to the file, when there is one.
func TestCompliancePush(t *testing.T) {
	t.Parallel()
	storers := registerTestStorers(t, "pushcheck", nil)
	passed := map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS}
	newOpts := func(t *testing.T, name string) *complianceOptions {
		t.Helper()
		opts := newComplianceOptions()
		opts.Framework = complianceFramework
		opts.Subject = "sha256:" + complianceDigest
		opts.ResultFiles = []string{complianceResults(t, passed)}
		opts.AttestFormat = "report"
		opts.Push = []string{"pushcheck:" + name}
		return opts
	}
	run := func(t *testing.T, opts *complianceOptions) error {
		t.Helper()
		require.NoError(t, opts.Validate())
		c := &cobra.Command{}
		c.SetOut(&bytes.Buffer{})
		c.SetContext(t.Context())
		_, err := opts.Run(c)
		return err
	}
	const reportType = "https://policylabs.dev/compliance/report/v0"

	// Pushing attests the check, with no file asked for
	t.Run("no-file", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "no-file")
		opts.AttestationPath = filepath.Join(t.TempDir(), "check.intoto.json")
		require.NoError(t, run(t, opts))

		stored := storers("no-file").envelopes()
		require.Len(t, stored, 1)
		require.Equal(t, reportType, string(stored[0].GetStatement().GetPredicateType()))
		require.NoFileExists(t, opts.AttestationPath)
	})

	t.Run("file-too", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "file-too")
		opts.AttestCheck = true
		opts.AttestationPath = filepath.Join(t.TempDir(), "check.intoto.json")
		require.NoError(t, run(t, opts))

		require.Len(t, storers("file-too").envelopes(), 1)
		data, err := os.ReadFile(opts.AttestationPath)
		require.NoError(t, err)
		require.Contains(t, string(data), reportType)
	})

	// What is pushed is signed when the check is
	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "signed")
		opts.Sign = true
		opts.SignerSet.Keys.PrivateKeyPaths = []string{compliancePrivateKey(t)}
		require.NoError(t, run(t, opts))

		stored := storers("signed").envelopes()
		require.Len(t, stored, 1)
		require.NotEmpty(t, stored[0].GetSignatures())
	})

	// A location that cannot be pushed to is refused before the check
	t.Run("bad-location", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "unused")
		opts.Push = []string{"nosuchtype:somewhere"}
		require.ErrorContains(t, run(t, opts), "push location")
	})

	t.Run("sign-needs-something-to-sign", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "unused")
		opts.Push = nil
		opts.Sign = true
		require.ErrorContains(t, opts.Validate(), "--sign requires")
		opts.Push = []string{"pushcheck:unused"}
		require.NotContains(t, errString(opts.Validate()), "--sign requires")
	})

	t.Run("format-is-checked", func(t *testing.T) {
		t.Parallel()
		opts := newOpts(t, "unused")
		opts.AttestFormat = "nope"
		require.ErrorContains(t, opts.Validate(), "invalid attestation format")
	})
}

// errString returns the message of an error, empty when there is none.
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// compliancePrivateKey writes a private key to sign with and returns its
// path.
func compliancePrivateKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "signing.key")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path
}

// Results are fetched by the subject from collectors, and read only when
// signed.
func TestComplianceCollectors(t *testing.T) {
	t.Parallel()
	passed := map[string]string{"01": papi.StatusPASS, "02": papi.StatusPASS}
	run := func(t *testing.T, opts *complianceOptions) (*compliance.Status, error) {
		t.Helper()
		opts.Framework = complianceFramework
		opts.Subject = "sha256:" + complianceDigest
		require.NoError(t, opts.Validate())
		c := &cobra.Command{}
		c.SetOut(&bytes.Buffer{})
		c.SetContext(t.Context())
		return opts.Run(c)
	}
	// jsonl writes attestations to a jsonl file, one a line, and returns
	// the init string of a collector that reads it.
	jsonl := func(t *testing.T, attestations ...[]byte) string {
		t.Helper()
		// Not t.TempDir: the jsonl collector leaves its file open, and
		// on Windows a directory with an open file cannot be removed,
		// which fails the test at cleanup.
		dir, err := os.MkdirTemp("", "compliance-collector-") //nolint:usetesting // see above
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:errcheck // best effort
		path := filepath.Join(dir, "attestations.jsonl")
		lines := make([][]byte, 0, len(attestations))
		for _, data := range attestations {
			var compact bytes.Buffer
			require.NoError(t, json.Compact(&compact, data))
			lines = append(lines, compact.Bytes())
		}
		require.NoError(t, os.WriteFile(path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
		return "jsonl:" + path
	}

	// Signed results are read, with the key to verify them
	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		private := compliancePrivateKey(t)
		opts := newComplianceOptions()
		opts.Collectors = []string{jsonl(t, complianceSignedResults(t, private, passed))}
		opts.KeyOptions.PublicKeyPaths = []string{compliancePublicKey(t, private)}
		status, err := run(t, opts)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusPass, status.Report.Status)
		require.Empty(t, status.Rejected)
	})

	// Unsigned results are not, though they would be when handed over
	t.Run("unsigned", func(t *testing.T) {
		t.Parallel()
		data, err := os.ReadFile(complianceResults(t, passed))
		require.NoError(t, err)
		opts := newComplianceOptions()
		require.True(t, opts.AdmitUnverified)
		opts.Collectors = []string{jsonl(t, data)}
		status, err := run(t, opts)
		require.NoError(t, err)
		require.Equal(t, fwk.StatusNotEvaluated, status.Report.Status)
		require.Len(t, status.Rejected, 1)
		require.Equal(t, compliance.ReasonUnverified, status.Rejected[0].Reason)
	})

	t.Run("bad-collector", func(t *testing.T) {
		t.Parallel()
		opts := newComplianceOptions()
		opts.Collectors = []string{"nonsense:spec"}
		_, err := run(t, opts)
		require.Error(t, err)
	})
}

// complianceSignedResults returns results attested and signed with the
// private key in a file.
func complianceSignedResults(t *testing.T, privateKeyPath string, controls map[string]string) []byte {
	t.Helper()
	unsigned, err := os.ReadFile(complianceResults(t, controls))
	require.NoError(t, err)

	set := signerOpts.DefaultSignerSet()
	set.Keys.PrivateKeyPaths = []string{privateKeyPath}
	s, err := signer.NewSignerFromSet(set)
	require.NoError(t, err)
	artifact, err := s.SignStatement(unsigned)
	require.NoError(t, err)
	var signed bytes.Buffer
	_, err = artifact.WriteTo(&signed)
	require.NoError(t, err)
	return signed.Bytes()
}

// compliancePublicKey writes the public key of a private key in a file and
// returns its path.
func compliancePublicKey(t *testing.T, privateKeyPath string) string {
	t.Helper()
	data, err := os.ReadFile(privateKeyPath)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	private, ok := parsed.(*ecdsa.PrivateKey)
	require.True(t, ok)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "signing.pub")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	return path
}
