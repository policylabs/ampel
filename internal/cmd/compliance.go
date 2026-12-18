// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	keyOpts "github.com/carabiner-dev/command/keys"
	"github.com/carabiner-dev/command/subject"
	"github.com/carabiner-dev/hasher"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	fwk "github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
	"github.com/policylabs/signer"
	signerOpts "github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
	"sigs.k8s.io/release-utils/helpers"

	"github.com/policylabs/ampel/internal/render"
	"github.com/policylabs/ampel/pkg/attest"
	"github.com/policylabs/ampel/pkg/compliance"
)

const (
	grpFramework = "framework"
	grpCheck     = "check"

	// formatTTY is the output format of the table on the terminal.
	formatTTY = "tty"

	// defaultCheckAttestationPath is where the attestation of a check is
	// written. It is not the default of the evaluation results, which a
	// check often reads.
	defaultCheckAttestationPath = "compliance.intoto.json"
)

var complianceFlagGroups = []flagGroup{
	{ID: grpSubject, Title: "Subject Specification:"},
	{ID: grpFramework, Title: "Framework Options:"},
	{ID: grpEvidence, Title: "Results Attestations:"},
	{ID: grpResults, Title: "Check Attestation & Output:"},
	{ID: grpSigning, Title: "Signing Flags:"},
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

	// Collectors are the init strings of the repositories to fetch the
	// results of the subject from.
	Collectors []string

	// Exclusions are the controls and items to leave out of the check, as
	// the flag takes them: ID[,ID...][:REASON].
	Exclusions []string

	// Format is the output format: a table, or the attestation of the
	// check as a VSA or an SVR.
	Format string

	// AttestCheck writes the attestation of the check to
	// AttestationPath, in AttestFormat.
	AttestCheck     bool
	AttestFormat    string
	AttestationPath string

	// Push are the repositories to push the attestation of the check to,
	// named as collectors are. The attestation pushed is the one in
	// AttestFormat, written to AttestationPath or not.
	Push []string

	// Sign signs the attestations of the check with the signer SignerSet
	// configures.
	Sign      bool
	SignerSet *signerOpts.SignerSet

	// SetExitCode makes the command exit non-zero when the subject does
	// not meet the framework.
	SetExitCode bool

	// PKI holds the certificates of an organization's PKI to trust when
	// verifying the signatures of results.
	PKI *signerOpts.PKIVerifySet
}

func newComplianceOptions() *complianceOptions {
	opts := &complianceOptions{
		SetExitCode:     true,
		Format:          formatTTY,
		AttestFormat:    formatVSA,
		AttestationPath: defaultCheckAttestationPath,
		SignerSet:       signerOpts.DefaultSignerSet(),
		PKI:             signerOpts.DefaultPKIVerifySet(pkiFlagPrefix),
	}
	// The results are handed over by whoever runs the command, so they
	// are read even when unsigned, unless signer identities are pinned.
	// Results fetched by a collector never get this treatment.
	opts.AdmitUnverified = true
	return opts
}

// AddFlags adds the flags of the check to a command.
func (o *complianceOptions) AddFlags(cmd *cobra.Command) {
	o.KeyOptions.AddFlags(cmd)
	o.PKI.AddFlags(cmd)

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
	cmd.Flags().StringSliceVarP(
		&o.Collectors, "collector", "c", []string{}, "attestation collectors to fetch the results of the subject from (signed results only)",
	)
	cmd.Flags().StringSliceVar(
		&o.IdentityStrings, "signer", []string{}, "define signer identities to accept results from",
	)
	cmd.Flags().StringArrayVar(
		&o.Exclusions, "exclude", []string{}, "controls or items to leave out of the check, and why: ID[,ID...][:REASON]",
	)
	cmd.Flags().BoolVar(
		&o.AllowNotEvaluated, "allow-not-evaluated", false, "let the check pass with controls that have no results",
	)
	cmd.Flags().BoolVar(
		&o.SetExitCode, "exit-code", true, "exit non-zero when the framework is not met",
	)
	cmd.Flags().StringVarP(
		&o.Format, "format", "f", formatTTY, fmt.Sprintf("output format %v", complianceFormats()),
	)

	groupFlags(cmd, grpSubject, "subject")
	groupFlags(cmd, grpFramework, "profile", "framework-id", "framework-uri")
	groupFlags(cmd, grpEvidence, "attestation", "collector", "key", "signer")
	groupFlags(cmd, grpEvidence, pkiFlagNames...)
	cmd.Flags().BoolVar(
		&o.AttestCheck, "attest-results", false, "write an attestation of the check to --results-path",
	)
	cmd.Flags().StringVar(
		&o.AttestFormat, "attest-format", o.AttestFormat, fmt.Sprintf("format used when attest-results is true %v", attest.CheckFormats),
	)
	cmd.Flags().StringVar(
		&o.AttestationPath, "results-path", o.AttestationPath, "path to the attestation of the check",
	)
	cmd.Flags().StringSliceVar(
		&o.Push, "push", []string{}, pushFlagHelp,
	)
	cmd.Flags().BoolVar(
		&o.Sign, "sign", false, "sign the attestation of the check",
	)
	o.SignerSet.AddFlags(cmd)

	groupFlags(cmd, grpCheck, "exclude", "allow-not-evaluated", "exit-code")
	groupFlags(cmd, grpResults, "format", "attest-results", "attest-format", "results-path", "push")
	groupFlags(cmd, grpSigning, "sign")
	groupFlagsByPrefix(cmd, grpSigning, "signing-", "sigstore-", "spiffe-")
	registerFlagGroups(cmd, complianceFlagGroups...)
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
	if _, err := parseExclusions(o.Exclusions); err != nil {
		errs = append(errs, err)
	}
	if !o.stdoutIsAttestation() {
		if _, err := render.GetComplianceDriver(o.Format); err != nil {
			errs = append(errs, fmt.Errorf("%w, use one of %v", err, complianceFormats()))
		}
	}
	if o.attests() && !slices.Contains(attest.CheckFormats, o.AttestFormat) {
		errs = append(errs, fmt.Errorf(
			"invalid attestation format %q, use one of %v", o.AttestFormat, attest.CheckFormats,
		))
	}
	if o.AttestCheck && o.AttestationPath == "" {
		errs = append(errs, errors.New("no path to write the attestation of the check to, use --results-path"))
	}
	if o.Sign {
		if !o.attests() && !o.stdoutIsAttestation() {
			errs = append(errs, errors.New("--sign requires --attest-results, --push or --format=vsa|svr (nothing to sign otherwise)"))
		}
		if err := o.SignerSet.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("validating signer config: %w", err))
		}
	}
	errs = append(errs, validatePKI(o.PKI))
	return errors.Join(errs...)
}

// SubjectDescriptor resolves the subject into a resource descriptor.
func (o *complianceOptions) SubjectDescriptor() (attestation.Subject, error) {
	return subjectDescriptor(o.Subject)
}

// subjectDescriptor resolves a subject named in a flag, a digest
// (algo:value) or the path of a file to hash, into a resource descriptor.
// As in verify, anything shaped like a digest is one and never a file, so a
// file cannot shadow a hash.
func subjectDescriptor(spec string) (attestation.Subject, error) {
	switch {
	case subject.LooksLikeDigest(spec):
		algo, val, err := subject.ParseDigest(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid subject hash %q: %w", spec, err)
		}
		return &intoto.ResourceDescriptor{
			Digest: map[string]string{string(algo): val},
		}, nil
	case helpers.Exists(spec):
		hashes, err := hasher.New().HashFiles([]string{spec})
		if err != nil {
			return nil, fmt.Errorf("hashing subject file: %w", err)
		}
		return hashes.ToResourceDescriptors()[0], nil
	default:
		return nil, fmt.Errorf("unable to identify subject string %q", spec)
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
file or a directory, with a gemara catalog, an OSCAL catalog or an OSCAL
profile. The check reads the results attestations (the results ampel verify
attests, VSAs or SVRs), and tells for every control of the framework if it
was evaluated on the subject and how it ended:

  ampel compliance check --subject sha256:6c3b... \
      https://example.com/framework.yaml results.intoto.json

The subject meets the framework when every control it defines passes. A
control with no results leaves the check incomplete, which is not a pass,
unless --allow-not-evaluated is set. Use --profile to check one profile or
level of the framework, and --exclude to leave controls out, with the
reason after a colon. The report of the check has it:

  --exclude "AC-03:We have no direct commits, every change is a merge"

Results name the controls as the authors of the policies wrote them. When
they do not declare the definition of their framework, tell the check the
identifiers they name it by with --framework-id.

Unsigned results are read when fed with -a|--attestation unless signer
identities are pinned with --signer.

Results can also be fetched by the subject from attestation collectors,
with -c|--collector. Fetched results are only read when their signature
verifies: give the keys to verify them with in --key.

The check is written as a table. With --format report it is written as an
attestation instead: the full report, with every control, its status and
the results it was drawn from. With --format vsa or --format svr it is
attested as a summary whose policy is the framework, listing the controls
that passed and, when the whole check passed with no control left out, a
level for the framework itself.

To keep the table and also write the attestation to a file, use
--attest-results, with --attest-format and --results-path. Add --sign to
sign the attestation.

With --push the attestation is also stored in attestation repositories,
named as collectors are, in the format of --attest-format:

  --attest-format report --sign --push github:example/project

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

// parseExclusions reads the values of --exclude, each ID[,ID...][:REASON].
// The reason is everything after the first colon, and is that of all
// the ids before it.
func parseExclusions(values []string) ([]*v0.Exclusion, error) {
	ret := []*v0.Exclusion{}
	for _, value := range values {
		ids, reason, _ := strings.Cut(value, ":")
		for id := range strings.SplitSeq(ids, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				return nil, fmt.Errorf("invalid exclusion %q: no control or item, use ID:REASON", value)
			}
			ret = append(ret, &v0.Exclusion{Id: id, Reason: strings.TrimSpace(reason)})
		}
	}
	return ret, nil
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

	if o.Exclude, err = parseExclusions(o.Exclusions); err != nil {
		return nil, err
	}

	sigVerifier, err := pkiSignatureVerifier(o.PKI)
	if err != nil {
		return nil, err
	}
	o.SignatureVerifier = sigVerifier

	if err := loadRepositoryTypes(); err != nil {
		return nil, fmt.Errorf("loading repository collector types: %w", err)
	}
	// Before the check, so that it does not run to find out there is
	// nowhere to push its attestation to.
	push, err := newPusher(o.Push)
	if err != nil {
		return nil, err
	}
	checker, err := compliance.New(compliance.WithCollectorInits(o.Collectors...))
	if err != nil {
		return nil, fmt.Errorf("creating the checker: %w", err)
	}

	status, err := checker.Check(c.Context(), &o.Options, o.Framework, subj)
	if err != nil {
		return nil, err
	}
	if err := o.writeComplianceReport(c.Context(), c.OutOrStdout(), status, push); err != nil {
		return nil, err
	}
	return status, nil
}

// exitNonZero reports if the command must exit with a non-zero code for
// the status of a check. As in verify, a subject that passed, enforced or
// not, exits zero. Anything else does not show that it meets the
// framework: a failure, a check that is incomplete, or one in which nothing was evaluated or
// nothing was asked for.
func (o *complianceOptions) exitNonZero(status string) bool {
	if !o.SetExitCode {
		return false
	}
	return status != fwk.StatusPass && status != fwk.StatusSoftFail
}

// complianceFormats returns the formats a check can be written in: the
// renderings of it and the attestations of it.
func complianceFormats() []string {
	formats := slices.Concat(render.ComplianceFormats(), attest.CheckFormats)
	slices.Sort(formats)
	return slices.Compact(formats)
}

// attests reports if the check is attested in AttestFormat: to write the
// attestation to a file, to push it, or both.
func (o *complianceOptions) attests() bool {
	return o.AttestCheck || len(o.Push) > 0
}

// stdoutIsAttestation reports if the output format is an attestation of
// the check and not a rendering of it.
func (o *complianceOptions) stdoutIsAttestation() bool {
	return slices.Contains(attest.CheckFormats, o.Format)
}

// attester returns the attester of the check, which signs when the
// options say so.
func (o *complianceOptions) attester() (*attest.ResultsAttester, error) {
	if !o.Sign {
		return attest.New(), nil
	}
	s, err := signer.NewSignerFromSet(o.SignerSet)
	if err != nil {
		return nil, fmt.Errorf("building signer: %w", err)
	}
	return attest.New(attest.WithSigner(s)), nil
}

// writeComplianceReport writes the report of a check in the format of the
// options: a table or the attestation of the check. Under the table it
// tells of the attestations that were not read. The attestation goes to a
// file as well when the options ask for it, and to the repositories of
// push: the same attestation, made once.
//
// The signer, when there is one, signs both the attestation written to the
// output and the one written to the file and pushed.
func (o *complianceOptions) writeComplianceReport(
	ctx context.Context, w io.Writer, status *compliance.Status, push *pusher,
) error {
	attester, err := o.attester()
	if err != nil {
		return err
	}

	if o.stdoutIsAttestation() {
		if err := attester.AttestCheckTo(w, status.Report, attest.WithFormat(o.Format)); err != nil {
			return fmt.Errorf("attesting the check: %w", err)
		}
	} else {
		driver, err := render.GetComplianceDriver(o.Format)
		if err != nil {
			return err
		}
		if err := driver.RenderCompliance(w, status.Report); err != nil {
			return fmt.Errorf("rendering the check: %w", err)
		}
		if n := len(status.Rejected); n > 0 {
			fmt.Fprintf(w, "Attestations not read: %d\n", n) //nolint:errcheck // terminal output
		}
	}

	if !o.attests() {
		return nil
	}
	// Rendered in full before the file is touched or anything is pushed:
	// a refused or failed attestation leaves nothing behind.
	var buf bytes.Buffer
	if err := attester.AttestCheckTo(&buf, status.Report, attest.WithFormat(o.AttestFormat)); err != nil {
		return fmt.Errorf("attesting the check: %w", err)
	}
	if o.AttestCheck {
		if err := os.WriteFile(o.AttestationPath, buf.Bytes(), 0o644); err != nil { //nolint:gosec // an attestation is meant to be read
			return fmt.Errorf("writing the attestation of the check: %w", err)
		}
	}
	return push.Push(ctx, buf.Bytes())
}
