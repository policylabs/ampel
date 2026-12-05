// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	keyOpts "github.com/carabiner-dev/command/keys"
	"github.com/carabiner-dev/command/subject"
	"github.com/carabiner-dev/hasher"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	fwk "github.com/policylabs/compliance"
	"github.com/spf13/cobra"
	"sigs.k8s.io/release-utils/helpers"

	"github.com/policylabs/ampel/pkg/compliance"
)

const (
	grpFramework = "framework"
	grpCheck     = "check"
)

var complianceFlagGroups = []flagGroup{
	{ID: grpSubject, Title: "Subject Specification:"},
	{ID: grpFramework, Title: "Framework Options:"},
	{ID: grpEvidence, Title: "Results Attestations:"},
	{ID: grpCheck, Title: "Check Flags:"},
}

// complianceOptions are the options of the compliance check command.
type complianceOptions struct {
	compliance.Options

	// KeyOptions are the public keys to verify signatures with.
	KeyOptions keyOpts.Options

	// Framework is the location of the definition of the framework.
	Framework string

	// Subject is what is checked: a digest (algo:value) or the path of
	// a file to hash.
	Subject string

	// SetExitCode makes the command exit non-zero when the subject does
	// not meet the framework.
	SetExitCode bool
}

func newComplianceOptions() *complianceOptions {
	opts := &complianceOptions{SetExitCode: true}
	// The results are handed over by whoever runs the command, so they
	// are read even when unsigned, unless signer identities are pinned.
	// Results fetched by a collector never get this treatment.
	opts.AdmitUnverified = true
	return opts
}

// AddFlags adds the flags of the check to a command.
func (o *complianceOptions) AddFlags(cmd *cobra.Command) {
	o.KeyOptions.AddFlags(cmd)

	cmd.Flags().StringVarP(
		&o.Subject, "subject", "s", "", "subject to check: a hash (algo:value) or the path to a file",
	)
	cmd.Flags().StringVar(
		&o.Profile, "profile", "", "profile/level of the framework to check instead of all",
	)
	cmd.Flags().StringSliceVar(
		&o.FrameworkIDs, "framework-id", []string{}, "framework ID as declared in policies",
	)
	cmd.Flags().StringVar(
		&o.FrameworkURI, "framework-uri", "", "canonical URI of a framework (when read from a file)",
	)
	cmd.Flags().StringSliceVarP(
		&o.ResultFiles, "attestation", "a", []string{}, "results attestations to read (admits unsigned)",
	)
	cmd.Flags().StringSliceVar(
		&o.IdentityStrings, "signer", []string{}, "define signer identities to accept results from",
	)
	cmd.Flags().StringSliceVar(
		&o.Skip, "skip", []string{}, "controls or requirements to leave out of the check",
	)
	cmd.Flags().BoolVar(
		&o.AllowNotEvaluated, "allow-not-evaluated", false, "don't fail on controls with no results",
	)
	cmd.Flags().BoolVar(
		&o.SetExitCode, "exit-code", true, "exit non-zero when the framework is not met",
	)

	groupFlags(cmd, grpSubject, "subject")
	groupFlags(cmd, grpFramework, "profile", "framework-id", "framework-uri")
	groupFlags(cmd, grpEvidence, "attestation", "key", "signer")
	groupFlags(cmd, grpCheck, "skip", "allow-not-evaluated", "exit-code")
	registerFlagGroups(cmd, complianceFlagGroups...)
	applyFlagGroupTemplate(cmd)
}

// Validate checks the options.
func (o *complianceOptions) Validate() error {
	errs := []error{}
	if o.Framework == "" {
		errs = append(errs, errors.New("no framework specified"))
	}
	if o.Subject == "" {
		errs = append(errs, errors.New("no subject specified, use --subject"))
	}
	return errors.Join(errs...)
}

// SubjectDescriptor resolves the subject into a resource descriptor. As in
// verify, anything shaped like a digest is one and never a file, so a file
// cannot shadow a hash.
func (o *complianceOptions) SubjectDescriptor() (attestation.Subject, error) {
	switch {
	case subject.LooksLikeDigest(o.Subject):
		algo, val, err := subject.ParseDigest(o.Subject)
		if err != nil {
			return nil, fmt.Errorf("invalid subject hash %q: %w", o.Subject, err)
		}
		return &intoto.ResourceDescriptor{
			Digest: map[string]string{string(algo): val},
		}, nil
	case helpers.Exists(o.Subject):
		hashes, err := hasher.New().HashFiles([]string{o.Subject})
		if err != nil {
			return nil, fmt.Errorf("hashing subject file: %w", err)
		}
		return hashes.ToResourceDescriptors()[0], nil
	default:
		return nil, fmt.Errorf("unable to identify subject string %q", o.Subject)
	}
}

func addCompliance(parentCmd *cobra.Command) {
	cmd := &cobra.Command{
		Short:             "check subjects against compliance frameworks",
		Use:               "compliance",
		PersistentPreRunE: initLogging,
	}
	cmd.AddCommand(newComplianceCheckCommand())
	parentCmd.AddCommand(cmd)
}

func newComplianceCheckCommand() *cobra.Command {
	opts := newComplianceOptions()
	cmd := &cobra.Command{
		Short: "check a subject against a compliance framework",
		Long: fmt.Sprintf(`
%s

Checks if a subject meets a compliance framework, based on attested results
of policy evaluations run on it.

The framework is the location of its definition: a URL, or the path of a
file or a directory, with a gemara or an OSCAL catalog. The check reads the
results attestations (the results ampel verify attests, VSAs or SVRs), and
tells for every control of the framework if it was evaluated on the subject
and how it ended:

  ampel compliance check --subject sha256:6c3b... \
      https://example.com/framework.yaml results.intoto.json

The subject meets the framework when every control it defines passes. A
control with no results fails the check, unless --allow-not-evaluated is
set. Use --profile to check one profile or level of the framework, and
--skip to leave controls out.

Results name the controls as the authors of the policies wrote them. When
they do not declare the definition of their framework, tell the check the
identifiers they name it by with --framework-id.

Unsigned results are read when fed with -a|--attestation unless signer
identities are pinned with --signer.

The command exits non-zero when the subject does not meet the framework.
`, AmpelBanner("compliance check")),
		Use:  "check --subject SUBJECT FRAMEWORK [results...]",
		Args: cobra.MinimumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			opts.Framework = args[0]
			opts.ResultFiles = append(opts.ResultFiles, args[1:]...)
			if err := opts.Validate(); err != nil {
				return err
			}
			c.SilenceUsage = true
			status, err := opts.Run(c)
			if err != nil {
				return err
			}
			if opts.exitNonZero(status.Report.Status) {
				os.Exit(1)
			}
			return nil
		},
	}
	opts.AddFlags(cmd)
	return cmd
}

// Run runs the check and writes its outcome.
func (o *complianceOptions) Run(c *cobra.Command) (*compliance.Status, error) {
	subj, err := o.SubjectDescriptor()
	if err != nil {
		return nil, err
	}
	keys, err := o.KeyOptions.ParseKeys()
	if err != nil {
		return nil, err
	}
	o.Keys = keys

	status, err := compliance.New().Check(c.Context(), &o.Options, o.Framework, subj)
	if err != nil {
		return nil, err
	}
	writeComplianceSummary(c.OutOrStdout(), status)
	return status, nil
}

// exitNonZero reports if the command must exit with a non-zero code for
// the status of a check. As in verify, a subject that passed, enforced or
// not, exits zero. Anything else does not show that it meets the
// framework: a failure, or a check in which nothing was evaluated or
// nothing was asked for.
func (o *complianceOptions) exitNonZero(status string) bool {
	if !o.SetExitCode {
		return false
	}
	return status != fwk.StatusPass && status != fwk.StatusSoftFail
}

// writeComplianceSummary writes the outcome of a check in a few lines.
func writeComplianceSummary(w io.Writer, status *compliance.Status) {
	report := status.Report
	name := report.Framework.Title
	if name == "" {
		name = report.Framework.ID
	}
	if report.Profile != "" {
		name += " (" + report.Profile + ")"
	}

	counts := map[string]int{}
	asked := 0
	for _, control := range report.Controls {
		counts[control.Status]++
		if control.Status != fwk.StatusNotApplicable && control.Status != fwk.StatusSkipped {
			asked++
		}
	}
	parts := []string{}
	for _, s := range []string{
		fwk.StatusPass, fwk.StatusSoftFail, fwk.StatusFail, fwk.StatusPartial,
		fwk.StatusNotEvaluated, fwk.StatusSkipped, fwk.StatusNotApplicable,
	} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}

	fmt.Fprintf(w, "Framework: %s\n", strings.TrimSpace(name)) //nolint:errcheck // terminal output
	fmt.Fprintf(w, "Status:    %s\n", report.Status)           //nolint:errcheck // terminal output
	fmt.Fprintf(w, "Controls:  %d checked", asked)             //nolint:errcheck // terminal output
	if len(parts) > 0 {
		fmt.Fprintf(w, ": %s", strings.Join(parts, ", ")) //nolint:errcheck // terminal output
	}
	fmt.Fprintln(w) //nolint:errcheck // terminal output
	if report.Status == fwk.StatusPass && !report.Complete {
		fmt.Fprintln(w, "Not every control was evaluated: nothing that was evaluated failed.") //nolint:errcheck // terminal output
	}
	if n := len(status.Rejected); n > 0 {
		fmt.Fprintf(w, "Attestations not read: %d\n", n) //nolint:errcheck // terminal output
	}
}
