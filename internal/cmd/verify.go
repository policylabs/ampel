// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	keyOpts "github.com/carabiner-dev/command/keys"
	"github.com/carabiner-dev/command/subject"
	"github.com/carabiner-dev/hasher"
	"github.com/fatih/color"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	signerOpts "github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
	"sigs.k8s.io/release-utils/helpers"

	"github.com/policylabs/ampel/internal/render"
	"github.com/policylabs/ampel/pkg/attest"
	acontext "github.com/policylabs/ampel/pkg/context"
	"github.com/policylabs/ampel/pkg/verifier"
)

// attestFormatFor maps a --format value to its canonical attester
// format name. Returns ok=false for non-attestation display formats
// (tty, html, markdown), which should still be rendered through the
// render engine. The "attestation" alias maps to "ampel" so the
// stdout output of --format=attestation matches what
// --attest-format=ampel produces.
func attestFormatFor(format string) (string, bool) {
	switch format {
	case "attestation":
		return "ampel", true
	case formatVSA:
		return formatVSA, true
	case formatSVR:
		return formatSVR, true
	default:
		return "", false
	}
}

const (
	formatVSA = "vsa"
	formatSVR = "svr"
)

const (
	grpSubject      = "subject"
	grpPolicy       = "policy"
	grpEvidence     = "evidence"
	grpContext      = "context"
	grpResults      = "results"
	grpSigning      = "signing"
	grpVerification = "verification"
)

// verifyFlagGroups defines the order and headings of the flag sections
// rendered by `ampel verify --help`. Empty groups are skipped, so the
// signing section won't appear until signer flags are wired in.
var verifyFlagGroups = []flagGroup{
	{ID: grpSubject, Title: "Subject Specification:"},
	{ID: grpPolicy, Title: "Policy Options & Specification:"},
	{ID: grpEvidence, Title: "Evidence Collection:"},
	{ID: grpContext, Title: "Context Definition:"},
	{ID: grpResults, Title: "Results Attestation & Output:"},
	{ID: grpSigning, Title: "Signing Flags:"},
	{ID: grpVerification, Title: "Verification Flags:"},
}

// subjectKind names how a verify command turns its argument into the
// subject it evaluates: a file or digest, a container image reference or
// an AI model directory.
type subjectKind string

const (
	subjectArtifact subjectKind = "artifact"
	subjectImage    subjectKind = "image"
	subjectModel    subjectKind = "model"
)

type verifyOptions struct {
	// SubjectKind records which verify subcommand is running. Empty means
	// artifact, the default when verify gets no subcommand.
	SubjectKind subjectKind

	// ImageRef is the container image reference verify image resolves to
	// the digest of the image manifest. RegistryAttestations adds the
	// collectors that read the attestations attached to it in its
	// registry.
	ImageRef             string
	ImagePlatform        string
	RegistryAttestations bool

	// ModelPath is the AI model directory (or single file) hashed by
	// verify model, with the paths left out of its digest and whether
	// symlinks in it are followed.
	ModelPath          string
	ModelIgnorePaths   []string
	ModelAllowSymlinks bool

	// FailSkip makes the command exit non-zero on a SKIP result. It only
	// matters with AllowSkip, which is what lets a run answer SKIP: the
	// record keeps the skip, the exit code treats it as a failure, so a
	// script can block on "nothing applied" without losing the record.
	FailSkip bool

	verifier.VerificationOptions
	keyOpts.Options
	PolicyLocation        string
	Format                string
	PolicyOutput          bool
	ContextEnv            bool
	ContextJSON           string
	ContextYAML           string
	ContextStringVals     []string
	Collectors            []string
	Publishers            []string
	Subject               string
	SubjectFile           string
	SubjectHash           string
	PolicyIdentityStrings []string
	PolicyVerify          bool
	PolicyKeyPaths        []string
	Sign                  bool
	SignerSet             *signerOpts.SignerSet

	// PKI holds the certificates of an organization's PKI to trust when
	// verifying the signatures of attestations.
	PKI *signerOpts.PKIVerifySet

	// Push are the repositories to push the results attestation to, named
	// as collectors are. The attestation pushed is the one in AttestFormat,
	// written to ResultsAttestationPath or not.
	Push []string
}

// addArtifactFlags adds the flags that name a file or digest subject. They
// are local to the command so subcommands that get their subject from
// their argument do not inherit them.
func (o *verifyOptions) addArtifactFlags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(
		&o.Subject, "subject", "s", "", "subject hash (algo:value) or path to file (alternative to positional argument)",
	)

	cmd.Flags().StringVar(
		&o.SubjectFile, "subject-file", "", "file to verify",
	)

	cmd.Flags().StringVar(
		&o.SubjectHash, "subject-hash", "", "hash to verify (algorithm:value, any in-toto DigestSet algorithm)",
	)
}

// addImageFlags adds the flags of the image subcommand.
func (o *verifyOptions) addImageFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(
		&o.ImagePlatform, "platform", "", "platform (os/arch[/variant]) whose manifest to verify when the reference is a multi-platform image",
	)
	cmd.Flags().BoolVar(
		&o.RegistryAttestations, "registry-attestations", true, "collect the attestations attached to the image in its registry (cosign .att tag and OCI referrers)",
	)
}

// addModelFlags adds the flags that tune how a model directory is hashed.
func (o *verifyOptions) addModelFlags(cmd *cobra.Command) {
	cmd.Flags().StringSliceVar(
		&o.ModelIgnorePaths, "ignore-path", []string{}, "paths to leave out of the model digest, relative to the model root (git metadata is always left out)",
	)

	cmd.Flags().BoolVar(
		&o.ModelAllowSymlinks, "allow-symlinks", false, "hash symlinks in the model through their targets instead of rejecting them",
	)
}

// AddFlags adds the flags shared by every verify command. The flags that
// name the subject are added per command by addArtifactFlags and friends,
// and groupFlags lays all of them out for --help.
func (o *verifyOptions) AddFlags(cmd *cobra.Command) {
	o.Options.AddFlags(cmd)
	cmd.PersistentFlags().StringVarP(
		&o.PolicyLocation, "policy", "p", "", "policy/policySet (h)json source location (file path, URL, or VCS locator)",
	)

	cmd.PersistentFlags().StringSliceVarP(
		&o.AttestationFiles, "attestation", "a", o.AttestationFiles, "additional attestations to read (admitted unsigned)",
	)

	cmd.PersistentFlags().BoolVar(
		&o.AttestResults, "attest-results", o.AttestResults, "write an attestation with the evaluation results to --results-path",
	)

	cmd.PersistentFlags().BoolVar(
		&o.EmbedEvidence, "embed-evidence", o.EmbedEvidence, "record the attestations evaluated in the results, to verify again from them with a results: collector",
	)

	cmd.PersistentFlags().BoolVar(
		&o.ComplianceSummary, "compliance-summary", verifier.DefaultVerificationOptions.ComplianceSummary, "record in the results the summary of the framework controls evaluated",
	)

	cmd.PersistentFlags().StringVar(
		&o.AttestFormat, "attest-format", verifier.DefaultVerificationOptions.AttestFormat, fmt.Sprintf("format used when attest-results is true %v", verifier.ResultsAttestationFormats),
	)

	cmd.PersistentFlags().StringSliceVarP(
		&o.ContextStringVals, "context", "x", []string{}, "evaluation context value definitions",
	)

	cmd.PersistentFlags().StringVar(
		&o.ContextJSON, "context-json", "", "JSON struct with the context definition or prefix with @ to read from a file",
	)

	cmd.PersistentFlags().StringVar(
		&o.ContextYAML, "context-yaml", "", "YAML struct with the context definition or prefix with @ to read from a file",
	)

	cmd.PersistentFlags().BoolVar(
		&o.ContextEnv, "context-env", true, "Support reading context values from env vars",
	)

	cmd.PersistentFlags().StringVar(
		&o.ResultsAttestationPath, "results-path", o.ResultsAttestationPath, "path to the evaluation results attestation",
	)

	cmd.PersistentFlags().StringVarP(
		&o.Format, "format", "f", "tty", fmt.Sprintf("output format %v", render.Formats()),
	)

	cmd.PersistentFlags().StringSliceVarP(
		&o.Collectors, "collector", "c", []string{}, "attestation collectors to initialize",
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.Push, "push", []string{}, pushFlagHelp,
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.Publishers, "publish", []string{}, "publishers to emit evaluation results to, as \"driver:spec\"",
	)

	cmd.PersistentFlags().BoolVar(
		&o.SetExitCode, "exit-code", true, "set a non-zero exit code on policy verification fail",
	)

	cmd.PersistentFlags().BoolVar(
		&o.AllowSkip, "allow-skip", false, "return raw SKIP instead of FAIL when nothing was verified",
	)

	cmd.PersistentFlags().BoolVar(
		&o.FailSkip, "fail-skip", false, "with --allow-skip, exit non-zero on a SKIP result while still recording it as such",
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.Policies, "pid", []string{}, "list of policy IDs to evaluate from a set (defaults to all)",
	)

	cmd.PersistentFlags().BoolVar(
		&o.PolicyOutput, "policy-out", false, "render the eval results per policy, more detailed than the set view",
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.IdentityStrings, "signer", []string{}, "list of signer identities to verify attestations",
	)

	cmd.PersistentFlags().BoolVar(
		&o.EnforceExpiration, "expiration", verifier.DefaultVerificationOptions.EnforceExpiration, "enforce policy expiration dates",
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.PolicyIdentityStrings, "policy-signer", []string{}, "signer identities to verify signed policies",
	)

	cmd.PersistentFlags().BoolVar(
		&o.PolicyVerify, "policy-verify", true, "verify policy signatures",
	)

	cmd.PersistentFlags().StringSliceVar(
		&o.PolicyKeyPaths, "policy-key", []string{}, "path to public keys to verify policies",
	)

	cmd.PersistentFlags().Int8Var(
		&o.ParallelWorkers, "workers", verifier.DefaultVerificationOptions.ParallelWorkers, "number of evaluation threads to run in parallel",
	)

	cmd.PersistentFlags().BoolVar(
		&o.AllowEmptySetChains, "allow-empty-set-chain", verifier.DefaultVerificationOptions.AllowEmptySetChains, "don't fail PolicySets when chains are empty",
	)

	cmd.PersistentFlags().BoolVar(
		&o.SkipUnsupportedRuntime, "skip-unsupported-runtime", verifier.DefaultVerificationOptions.SkipUnsupportedRuntime, "soft-fail policies when the runtime or plugins are unavailable",
	)

	cmd.PersistentFlags().BoolVar(
		&o.Sign, "sign", false, "sign the results attestation",
	)
	o.SignerSet.AddFlags(cmd)
	o.PKI.AddFlags(cmd)
}

// groupFlags buckets the flags registered on cmd under the --help headings.
// Flag names a command does not define are skipped, so the same list serves
// every verify command.
func (o *verifyOptions) groupFlags(cmd *cobra.Command) {
	groupFlags(cmd, grpSubject, "subject", "subject-file", "subject-hash", "platform", "ignore-path", "allow-symlinks")
	groupFlags(cmd, grpPolicy, "policy", "pid", "policy-out", "policy-verify", "policy-key", "policy-signer", "expiration")
	groupFlags(cmd, grpEvidence, "key", "attestation", "collector", "signer", "registry-attestations")
	groupFlags(cmd, grpEvidence, pkiFlagNames...)
	groupFlags(cmd, grpContext, "context", "context-json", "context-yaml", "context-env")
	groupFlags(cmd, grpResults, "attest-results", "embed-evidence", "attest-format", "results-path", "push", "format", "publish")
	groupFlags(cmd, grpVerification, "exit-code", "allow-skip", "fail-skip", "workers", "allow-empty-set-chain", "skip-unsupported-runtime")
	groupFlags(cmd, grpSigning, "sign")
	// Sweep every flag the SignerSet just registered into the
	// Signing section. Doing it post-hoc keeps the signer library's
	// AddFlags surface untouched.
	groupFlagsByPrefix(cmd, grpSigning, "signing-", "sigstore-", "spiffe-")

	registerFlagGroups(cmd, verifyFlagGroups...)
}

// kind returns the subject kind in effect, artifact when none was set.
func (o *verifyOptions) kind() subjectKind {
	if o.SubjectKind == "" {
		return subjectArtifact
	}
	return o.SubjectKind
}

// SubjectDescriptor resolves the subject read from the command line into a
// resource descriptor: a digest is used as given, a file is hashed, an
// image reference is resolved at its registry and a model directory is
// hashed the way model signing does.
func (o *verifyOptions) SubjectDescriptor() (attestation.Subject, error) {
	switch o.kind() {
	case subjectImage:
		return imageSubject(context.Background(), o.ImageRef, o.ImagePlatform)
	case subjectModel:
		return modelSubject(o.ModelPath, o.ModelIgnorePaths, o.ModelAllowSymlinks)
	case subjectArtifact:
	}

	// If we have a hash, check it and create the descriptor:
	if o.SubjectHash != "" {
		algo, val, err := subject.ParseDigest(o.SubjectHash)
		if err != nil {
			return nil, fmt.Errorf("invalid subject hash %q: %w", o.SubjectHash, err)
		}

		return &intoto.ResourceDescriptor{
			Digest: map[string]string{string(algo): val},
		}, nil
	}

	hashes, err := hasher.New().HashFiles([]string{o.SubjectFile})
	if err != nil {
		return nil, fmt.Errorf("hashing subject file: %w", err)
	}
	return hashes.ToResourceDescriptors()[0], nil
}

// LoadPublicKeys parses the public keys and loads them into the verification
// options set, with the verifier that trusts the PKI certificates given.
func (o *verifyOptions) LoadPublicKeys() error {
	keys, err := o.ParseKeys()
	if err != nil {
		return err
	}
	o.Keys = keys

	sigVerifier, err := pkiSignatureVerifier(o.PKI)
	if err != nil {
		return err
	}
	o.SignatureVerifier = sigVerifier
	return nil
}

func (o *verifyOptions) Validate() error {
	errs := []error{
		o.VerificationOptions.Validate(),
	}
	switch o.kind() {
	case subjectImage:
		if o.ImageRef == "" {
			errs = append(errs, errors.New("no image reference specified"))
		}
	case subjectModel:
		if o.ModelPath == "" {
			errs = append(errs, errors.New("no model path specified"))
		}
	case subjectArtifact:
		if o.SubjectFile == "" && o.SubjectHash == "" {
			errs = append(errs, fmt.Errorf("no subject specified (use --subject, --subject-file or --subject-hash)"))
		}

		if o.SubjectFile != "" && o.SubjectHash != "" {
			errs = append(errs, fmt.Errorf("subject specified twice (as file and hash)"))
		}
	}

	if o.PolicyLocation == "" {
		errs = append(errs, errors.New("a policy file must be defined"))
	}

	if o.Format == "" {
		errs = append(errs, errors.New("no output format defined"))
	} else if !slices.Contains(render.Formats(), o.Format) {
		errs = append(errs, fmt.Errorf("invalid format %q (must be one of %v)", o.Format, render.Formats()))
	}

	if o.ParallelWorkers <= 0 {
		errs = append(errs, errors.New("parallel workers must be larger than 0"))
	}

	if len(o.AttestationFiles) == 0 && len(o.Collectors) == 0 {
		errs = append(errs, errors.New("no attestation sources specified (collectors or files)"))
	}

	// Every status the run may answer must be one its outputs can render
	// and attest; the drivers say which they can. Asking now keeps a run
	// from ending in results that cannot be written.
	errs = append(errs, o.checkOutputsRenderStatuses()...)

	if o.Sign {
		_, stdoutIsAttest := attestFormatFor(o.Format)
		if !o.attests() && !stdoutIsAttest {
			errs = append(errs, errors.New("--sign requires --attest-results, --push or --format=attestation|vsa|svr (nothing to sign otherwise)"))
		}
		if err := o.SignerSet.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("validating signer config: %w", err))
		}
	}
	errs = append(errs, validatePKI(o.PKI))

	return errors.Join(errs...)
}

// attests reports if the results are attested in AttestFormat: to write
// the attestation to a file, to push it, or both.
func (o *verifyOptions) attests() bool {
	return o.AttestResults || len(o.Push) > 0
}

// possibleStatuses lists the statuses a run may answer at the root: a
// verdict always, and SKIP when the options allow it.
func (o *verifyOptions) possibleStatuses() []string {
	statuses := []string{papi.StatusPASS, papi.StatusFAIL, papi.StatusSOFTFAIL}
	if o.AllowSkip {
		statuses = append(statuses, papi.StatusSKIP)
	}
	return statuses
}

// checkOutputsRenderStatuses asks the output driver and, when results are
// attested, the attestation format whether they can render every status the
// run may answer, and returns an error for each one they cannot.
func (o *verifyOptions) checkOutputsRenderStatuses() []error {
	errs := []error{}
	driver := render.GetDriverBytType(o.Format)
	attester := attest.New()
	for _, status := range o.possibleStatuses() {
		if driver != nil && !driver.SupportsStatus(status) {
			errs = append(errs, fmt.Errorf(
				"--format=%s cannot render a %s result, which this run may produce (pick a format that can, or drop --allow-skip)",
				o.Format, status,
			))
		}
		if o.attests() && !attester.SupportsStatus(o.AttestFormat, status) {
			errs = append(errs, fmt.Errorf(
				"--attest-format=%s cannot record a %s result, which this run may produce (pick a format that can, or drop --allow-skip)",
				o.AttestFormat, status,
			))
		}
	}
	return errs
}

func addVerify(parentCmd *cobra.Command) {
	cmd, _ := newVerifyCommand()
	parentCmd.AddCommand(cmd)
}

// newVerifyOptions returns the options every verify command binds to.
func newVerifyOptions() *verifyOptions {
	opts := &verifyOptions{
		VerificationOptions: verifier.NewVerificationOptions(),
		SignerSet:           signerOpts.DefaultSignerSet(),
		PKI:                 signerOpts.DefaultPKIVerifySet(pkiFlagPrefix),
	}
	// Attestations passed with --attestation are evidence the user chose to
	// hand the verifier, so they are admitted even when unsigned or signed
	// with a key we do not hold (unless the policy pins signer identities).
	//
	// Evidence fetched by collectors never gets this treatment.
	opts.AdmitUnverified = true
	return opts
}

// verifyLong is the help text shared by verify and verify artifact.
func verifyLong() string {
	return fmt.Sprintf(`
%s

Ampel verify checks an artifact (a subject) against a policy file to assert
the policy tenets to be true.

To verify an artifact, ampel required three pieces:

%s
This is often an artifact such as a file. Most commonly, a policy will be evaluated
against a hash. AMPEL can compute the hashes from files for you (--subject-file)
or you can specify a hash in the command line using --subject-hash.

Files and digests are verified by "ampel verify artifact"; other kinds of
subjects get their own subcommand: "ampel verify image" resolves a container
image reference to its manifest digest and "ampel verify model" hashes an AI
model directory the way model signing does. Running "ampel verify" with no
subcommand is the same as "ampel verify artifact".

%s
The policy code. Ampel policies are written in JSON, they can be signed and verified 
just as any other attestation. The policy contains Tenets, the principles that
we want to be true to verify an artifact. Tenets are written in a language such
as CEL and once verified are turned into Assertions once verified using available 
evidence.

%s
Evidence lets Ampel prove that the policy Tenets are true. Ampel is designed to
operate on signed attestations which capture evidence in an envelope that makes
it immutable, verifiable and linked to an identity to ensure the highest levels
of trust. Attestations can be supplied through the command line or can be obtained
using a collector.

		`,
		AmpelBanner("Amazing Multipurpose Policy Engine and L"),
		color.New(color.FgHiWhite).Sprint("The Subject"),
		color.New(color.FgHiWhite).Sprint("The Policy"),
		color.New(color.FgHiWhite).Sprint("Attested Evidence"),
	)
}

// artifactPreRun reads the artifact subject from the positional argument
// or the --subject flag and sorts it into a digest or a file.
func artifactPreRun(opts *verifyOptions) func(*cobra.Command, []string) error {
	return func(_ *cobra.Command, args []string) error {
		opts.SubjectKind = subjectArtifact
		if len(args) > 0 {
			if opts.Subject == "" {
				opts.Subject = args[0]
			} else if opts.Subject != args[0] {
				return fmt.Errorf("subject specified twice: got %q from positional argument and %q from -s flag (use only one)", args[0], opts.Subject)
			}
		}

		if opts.Subject != "" {
			switch {
			// Anything shaped like a digest is treated as one, never as a
			// file, so a carefully placed file cannot shadow a hash.
			case subject.LooksLikeDigest(opts.Subject):
				if _, _, err := subject.ParseDigest(opts.Subject); err != nil {
					return fmt.Errorf("invalid subject hash %q: %w", opts.Subject, err)
				}
				if opts.SubjectHash == "" {
					opts.SubjectHash = opts.Subject
				} else if opts.SubjectHash != opts.Subject {
					return fmt.Errorf("subject hash specified twice")
				}
			case helpers.Exists(opts.Subject):
				if opts.SubjectFile == "" {
					opts.SubjectFile = opts.Subject
				} else {
					return fmt.Errorf("subject file specified twice")
				}
			default:
				return fmt.Errorf("unable to identify subject string %q", opts.Subject)
			}
		}

		return nil
	}
}

// subcommandUsage renders the short usage a bare "ampel verify" prints:
// the banner, the subcommand usage line and the subcommand list. The
// artifact form of the command and its flags stay in the full help.
func subcommandUsage(c *cobra.Command) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n\n", AmpelBanner(c.Short))
	fmt.Fprintf(&sb, "Usage:\n  %s [command]\n\n", c.CommandPath())
	sb.WriteString("Available Commands:\n")
	for _, sub := range c.Commands() {
		if !sub.IsAvailableCommand() {
			continue
		}
		fmt.Fprintf(&sb, "  %-*s %s\n", sub.NamePadding(), sub.Name(), sub.Short)
	}
	fmt.Fprintf(&sb, "\nUse \"%s [command] --help\" for more information about a command.\n", c.CommandPath())
	return sb.String()
}

// runVerify is the RunE every verify command shares.
func runVerify(opts *verifyOptions) func(*cobra.Command, []string) error {
	return func(c *cobra.Command, _ []string) error {
		c.SilenceUsage = true
		return opts.Run()
	}
}

// newVerifyCommand builds the verify command and returns it along with the
// options it is bound to. The command itself verifies an artifact, the
// same as its artifact subcommand, so "ampel verify FILE" keeps working;
// the other subcommands take other kinds of subjects.
func newVerifyCommand() (*cobra.Command, *verifyOptions) {
	opts := newVerifyOptions()
	evalCmd := &cobra.Command{
		Short:             "check artifacts against a policy",
		Long:              verifyLong(),
		Use:               "verify [subject]",
		Args:              cobra.MaximumNArgs(1),
		SilenceUsage:      false,
		SilenceErrors:     false,
		PersistentPreRunE: initLogging,
		PreRunE:           artifactPreRun(opts),
		// Bare "ampel verify" lists the subcommands instead of complaining
		// about a missing subject. Anything else, even a lone flag, is an
		// attempt at an artifact run and gets validated as one.
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 0 && c.Flags().NFlag() == 0 {
				_, err := fmt.Fprint(c.OutOrStdout(), subcommandUsage(c))
				return err
			}
			return runVerify(opts)(c, args)
		},
	}

	opts.AddFlags(evalCmd)
	opts.addArtifactFlags(evalCmd)
	opts.groupFlags(evalCmd)

	evalCmd.AddCommand(
		newVerifyArtifactCommand(opts),
		newVerifyImageCommand(opts),
		newVerifyModelCommand(opts),
	)
	return evalCmd, opts
}

// newVerifyArtifactCommand builds "verify artifact", the explicit form of
// the default verify behavior.
func newVerifyArtifactCommand(opts *verifyOptions) *cobra.Command {
	cmd := &cobra.Command{
		Short:         "check a file or digest against a policy",
		Long:          verifyLong(),
		Use:           "artifact [subject]",
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  false,
		SilenceErrors: false,
		PreRunE:       artifactPreRun(opts),
		RunE:          runVerify(opts),
	}
	opts.AddFlags(cmd)
	opts.addArtifactFlags(cmd)
	opts.groupFlags(cmd)
	return cmd
}

// Run executes the verify command logic.
func (opts *verifyOptions) Run() error {
	// Validate options
	if err := opts.Validate(); err != nil {
		return err
	}

	// Read the subject from the specified string:
	subj, err := opts.SubjectDescriptor()
	if err != nil {
		return fmt.Errorf("resolving subject string: %w", err)
	}

	// Parse any keys for the policy check
	keys, err := parsePolicyKeys(opts)
	if err != nil {
		return err
	}

	// Set up the collector and verifier early so we can pre-fetch
	// attestations concurrently with policy compilation.
	if err := loadRepositoryTypes(); err != nil {
		return fmt.Errorf("loading repository collector types: %w", err)
	}

	// Before the evaluation, so that it does not run to find out there is
	// nowhere to push its attestation to.
	push, err := newPusher(opts.Push)
	if err != nil {
		return err
	}

	if err := opts.LoadPublicKeys(); err != nil {
		return fmt.Errorf("loading keys: %w", err)
	}

	ampel, err := verifier.New(
		verifier.WithCollectorInits(opts.Collectors),
		verifier.WithPublisherInits(opts.Publishers),
		verifier.WithKeys(opts.Keys...),
		verifier.WithSignatureVerifier(opts.SignatureVerifier),
	)
	if err != nil {
		return fmt.Errorf("creating verifier: %w", err)
	}

	// Build the context providers as specified in the options
	if err := opts.buildContextProviders(); err != nil {
		return fmt.Errorf("building context providers: %w", err)
	}

	// Run policy compilation and attestation pre-fetch concurrently.
	// Policy compilation (git clone for remote policies) and collector
	// fetching (OCI registry I/O) are independent and expensive.
	var (
		compileSet *papi.PolicySet
		compilePcy *papi.Policy
		compileGrp *papi.PolicyGroup
		compileVer attestation.Verification
		compileErr error
		wg         sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		compileSet, compilePcy, compileGrp, compileVer, compileErr = policy.NewCompiler().CompileVerifyLocation(
			opts.PolicyLocation,
			options.WithIdentityString(opts.PolicyIdentityStrings...),
			options.WithPublicKey(keys...),
			// A signed policy is verified as the evidence is: the PKI
			// the run trusts covers both.
			options.WithSignatureVerifier(opts.SignatureVerifier),
			options.WithVerifySignatures(opts.PolicyVerify),
		)
	}()

	// Pre-fetch attestations into the collector's cache so that the
	// Verify call below gets an immediate cache hit.
	wg.Add(1)
	go func() {
		defer wg.Done()
		//nolint:errcheck,gosec // Best-effort cache warming; Verify will re-fetch on miss.
		ampel.Collector.FetchAttestationsBySubject(
			context.Background(), []attestation.Subject{subj},
			// As the verifier fetches them: with their content kept when
			// the evidence is to be embedded in the results.
			collector.WithKeepContent(opts.EmbedEvidence),
			collector.WithGitDigestEquivalence(opts.GitDigestEquivalence),
		)
	}()

	wg.Wait()

	if compileErr != nil {
		return fmt.Errorf("compiling policy: %w", verifier.ExplainLoadError(compileErr))
	}

	if opts.PolicyVerify && compileVer != nil {
		if !compileVer.GetVerified() {
			//nolint:errcheck,forcetypeassert
			return fmt.Errorf("policy signature verification failed: %w", compileVer.(error))
		}
	}

	// Run the evaluation (attestations should already be cached):
	results, err := ampel.Verify(context.Background(), &opts.VerificationOptions, policy.PolicyOrSetOrGroup(compileSet, compilePcy, compileGrp), subj)
	if err != nil {
		return fmt.Errorf("running subject verification: %w", err)
	}

	stdoutAttestFmt, stdoutIsAttest := attestFormatFor(opts.Format)

	// Build the attester once. The signer (when --sign is set)
	// applies to both the file output (--attest-results) and the
	// stdout attestation output (--format=attestation|vsa|svr).
	var attesterOpts []attest.FnOpt
	if opts.Sign {
		s, err := signer.NewSignerFromSet(opts.SignerSet)
		if err != nil {
			return fmt.Errorf("building signer: %w", err)
		}
		attesterOpts = append(attesterOpts, attest.WithSigner(s))
	}
	attester := attest.New(attesterOpts...)

	if err := opts.attestResults(context.Background(), attester, results, push); err != nil {
		return err
	}

	if stdoutIsAttest {
		if err := attester.AttestTo(
			os.Stdout, results, attest.WithFormat(stdoutAttestFmt),
		); err != nil {
			return fmt.Errorf("rendering attestation to stdout: %w", err)
		}
		if opts.exitNonZero(results.GetStatus()) {
			os.Exit(1)
		}
		return nil
	}

	eng := render.NewEngine()
	if err := eng.SetDriver(opts.Format); err != nil {
		return err
	}

	switch r := results.(type) {
	case *papi.Result:
		if err := eng.RenderResult(os.Stdout, r); err != nil {
			return fmt.Errorf("rendering result: %w", err)
		}
	case *papi.ResultGroup:
		if err := eng.Driver.RenderResultGroup(os.Stdout, r); err != nil {
			return fmt.Errorf("rendering result: %w", err)
		}
	case *papi.ResultSet:
		if opts.PolicyOutput || len(opts.Policies) > 0 {
			for _, r := range r.GetResults() {
				if err := eng.RenderResult(os.Stdout, r); err != nil {
					return fmt.Errorf("rendering results: %w", err)
				}
			}
			for _, g := range r.GetGroups() {
				if err := eng.Driver.RenderResultGroup(os.Stdout, g); err != nil {
					return fmt.Errorf("rendering group results: %w", err)
				}
			}
		} else if err := eng.RenderResultSet(os.Stdout, r); err != nil {
			return fmt.Errorf("rendering results: %w", err)
		}
	}

	if opts.exitNonZero(results.GetStatus()) {
		os.Exit(1)
	}

	return nil
}

// attestResults attests the results in AttestFormat, writes the
// attestation to ResultsAttestationPath when the options ask for the file
// and pushes it to the repositories of push. The file and the repositories
// get the same attestation, made once. It is rendered in full before the
// file is touched or anything is pushed: a refused or failed attestation
// leaves nothing behind.
func (opts *verifyOptions) attestResults(
	ctx context.Context, attester *attest.ResultsAttester, results papi.Results, push *pusher,
) error {
	if !opts.attests() {
		return nil
	}
	var buf bytes.Buffer
	if err := attester.AttestTo(&buf, results, attest.WithFormat(opts.AttestFormat)); err != nil {
		return fmt.Errorf("attesting results: %w", err)
	}
	if opts.AttestResults {
		if err := os.WriteFile(opts.ResultsAttestationPath, buf.Bytes(), 0o644); err != nil { //nolint:gosec // an attestation is meant to be read
			return fmt.Errorf("writing results attestation: %w", err)
		}
	}
	return push.Push(ctx, buf.Bytes())
}

// buildContextProviders initializes the context providers defined in the
// options set.
func (opts *verifyOptions) buildContextProviders() (err error) {
	// Pass the -x flags as a new StringMapList list provider
	if len(opts.ContextStringVals) > 0 {
		l, err := acontext.NewStringMapList(opts.ContextStringVals)
		if err != nil {
			return err
		}
		opts.WithContextProvider(l)
	}

	// Read the evaluation context data from JSON:
	if opts.ContextJSON != "" {
		var provider acontext.Provider
		// If the JSON file starts with an @, then we read from a file (curl style)
		path, ok := strings.CutPrefix(opts.ContextJSON, "@")
		if ok {
			provider, err = acontext.NewProviderFromJSONFile(path)
			if err != nil {
				return fmt.Errorf("processing JSON context file: %w", err)
			}
		} else {
			provider, err = acontext.NewProviderFromJSON(strings.NewReader(opts.ContextJSON))
			if err != nil {
				return fmt.Errorf("processing JSON context: %w", err)
			}
		}
		opts.WithContextProvider(provider)
	}

	// Read the evaluation context data from YAML:
	if opts.ContextYAML != "" {
		var provider acontext.Provider
		// If the YAML file starts with an @, then we read from a file (curl style)
		path, ok := strings.CutPrefix(opts.ContextYAML, "@")
		if ok {
			provider, err = acontext.NewProviderFromYAMLFile(path)
			if err != nil {
				return fmt.Errorf("processing YAML context file: %w", err)
			}
		} else {
			provider, err = acontext.NewProviderFromYAML(strings.NewReader(opts.ContextYAML))
			if err != nil {
				return fmt.Errorf("processing YAML context: %w", err)
			}
		}
		opts.WithContextProvider(provider)
	}

	// Load the environment context reader if selected
	if opts.ContextEnv {
		opts.WithContextProvider(acontext.NewEnvContextReader())
	}
	return nil
}

// parsePolicyKeys parses the policy public keus
func parsePolicyKeys(opt *verifyOptions) ([]key.PublicKeyProvider, error) {
	parser := key.NewParser()
	ret := []key.PublicKeyProvider{}
	for _, path := range opt.PolicyKeyPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading policy key file: %w", err)
		}
		k, err := parser.ParsePublicKey(data)
		if err != nil {
			return nil, fmt.Errorf("parsing public key: %w", err)
		}
		ret = append(ret, k)
	}
	return ret, nil
}

// exitNonZero reports if the command must exit with a non-zero code for the
// given evaluation status. --exit-code=false disables result-based exit
// codes altogether; with it on, FAIL exits non-zero. A SKIP only reaches
// here when --allow-skip asked for it; it exits zero like a PASS unless
// --fail-skip asks for a script to block on it too.
func (opts *verifyOptions) exitNonZero(status string) bool {
	if !opts.SetExitCode {
		return false
	}
	switch status {
	case papi.StatusFAIL:
		return true
	case papi.StatusSKIP:
		return opts.FailSkip
	default:
		return false
	}
}
