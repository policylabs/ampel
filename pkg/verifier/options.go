// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"errors"
	"fmt"
	"slices"

	"github.com/policylabs/attestation"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"

	"github.com/policylabs/ampel/pkg/context"
	"github.com/policylabs/ampel/pkg/evaluator/cel"
	"github.com/policylabs/ampel/pkg/evaluator/class"
	"github.com/policylabs/ampel/pkg/evaluator/options"
)

var ResultsAttestationFormats = []string{
	"ampel", // Regular ampel resultSet
	"vsa",   // Verification Summary Attestation
	"svr",   // Simple Verification Result
}

type VerificationOptions struct {
	// Embed the evaluator options
	options.EvaluatorOptions

	// Collectors is a collection of configured attestation fetchers
	Collectors []attestation.Fetcher

	// ContextProviders has a list of providers to read contextual data
	ContextProviders []context.Provider

	// AttestationFiles are additional attestations passed manually
	AttestationFiles []string

	// Attestations are preparsed attestations the policy evaluator receives
	// when called, usually preparsed by the PolicySet evaluator.
	Attestations []attestation.Envelope

	// DefaultEvaluator is the default evaluator we use when a policy does
	// not define one.
	DefaultEvaluator class.Class

	// AttestResults will generate an attestation of the evaluation results
	AttestResults bool

	// AttestFormat specifies the format used when AttestResults is true
	AttestFormat string

	// ResultsAttestationPath stores the path to write the results attestation
	ResultsAttestationPath string

	// EmbedEvidence records in the results the attestations the policies
	// were evaluated on, not only references to them: the content of each
	// one travels, once, in the resource descriptor that references it.
	// Results recorded this way are enough to run the evaluation again
	// without going to where the evidence came from, by reading it back
	// with the results repository (collector init string "results:<path>").
	//
	// The collectors are asked to keep the content of what they read, so
	// every attestation is held in memory twice while the evaluation runs,
	// and the results grow by the size of the evidence. Verify settles
	// what the results carry; the results of calling VerifySubjectWith*
	// directly keep the content in every reference.
	EmbedEvidence bool

	// ComplianceSummary records in the results the summary of the framework
	// controls the evaluation exercised and the status each one ended in.
	// On by default. Verify writes it to the results of the material it was
	// asked to evaluate; the results of calling VerifySubjectWith* directly
	// have none.
	ComplianceSummary bool

	// SetExitCode sets a non-zero exit code on artifact verification
	SetExitCode bool

	// AllowSkip lets the material the verifier was asked to evaluate (the
	// root material: the policy, set or group handed to Verify) answer SKIP
	// when nothing applied to the subject: a policy whose condition is
	// false, or a set or group whose members all skipped. Off, the default,
	// such an evaluation fails with ErrAllSkipped: the verifier was asked
	// to verify and nothing was verified. Nested material keeps answering
	// SKIP either way; only the root is translated.
	AllowSkip bool

	// Policies to evaluate from a PolicySet. Default is to evaluate all.
	Policies []string

	// GitDigestEquivalence matches the id of a git object with the plain
	// hash it is when looking for attestations about a subject: a commit,
	// a tree, a blob or a tag (gitCommit:abc) and a sha1, or a sha256 in a
	// repository of that object format (sha1:abc), are the same digest
	// whichever way the subject or the evidence states it. The subject is
	// never changed: it is matched, and asked of the collectors, as given.
	GitDigestEquivalence bool

	// IdentityStrings feeds the signature identities to add to the policy
	// definitions when verifying signatures.
	IdentityStrings []string

	// Keys is a list of public key providers that will be used to verify signed
	// items. These keys will be supplied to verifiers when checking signatures of
	// signed stuff (ie DSSE envelopes). It is up to the policy to recognize any
	// of the matched keys as valid identities.
	//
	// Note that each signature will be verified against all keys loaded, so clients
	// are advised to load only those keys required for each policy evaluation.
	Keys []key.PublicKeyProvider

	// SignatureVerifier verifies the signatures of attestations in place
	// of the verifier shared by every envelope, which is built from the
	// defaults of the signer library. Set it to verify with trust
	// material of your own: the certificates of an organization's PKI
	// (signer options TrustedCertificatesPEM), for example. Keys are
	// still handed to it with each signature.
	SignatureVerifier *signer.Verifier

	// EnforceExpiration forces evaluations to fail when the policy or policy set
	// expiration date has passed. If no expiration date is set, this setting is ignored.
	EnforceExpiration bool

	// AllowEmptySetChains prevents the policy from failing if the chain selectors
	// don't return any mutated subjects.
	AllowEmptySetChains bool

	// LazyBlockEval causes block evaluations to stop as soon as the blocks status
	// is known. This makes evaluation faster but also means that some policies in
	// the block may not be evaluated (and missing from the group's resultSet)
	LazyBlockEval bool

	// ErrOnMissingAttestations causes the verifier to return ErrMissingAttestations
	// (as a Go error wrapped via errors.Join) the moment any tenet cannot be
	// evaluated due to missing attestations. The EvalResult is still populated
	// in Error.Message so callers retain diagnostic detail.
	//
	// The default (false) causes the missing attestations error to surface
	// only as a failed EvalResult, not as a top-level Go error.
	//
	// Intended for programmatic callers that want to detect this condition
	// distinctly from policy violations or signature failures (for example,
	// to drive a wait+retry loop while attestations land).
	ErrOnMissingAttestations bool

	// AdmitUnverified admits attestations that were passed explicitly to the
	// verifier (through Attestations or AttestationFiles) even when they are
	// unsigned or their signature could not be verified, provided the policy
	// pins no signer identities. It exists for callers that hand the verifier
	// evidence on purpose, such as the ampel CLI's --attestation flag, and
	// never applies to attestations fetched by collectors. Admitted
	// unverified attestations reach policies with verification.verified set
	// to false. When the policy (or IdentityStrings) pins signer identities,
	// unverified attestations are always skipped.
	AdmitUnverified bool
}

// Validate checks the options set
func (opts *VerificationOptions) Validate() error {
	errs := []error{}
	if opts.AttestFormat != "" && !slices.Contains(ResultsAttestationFormats, opts.AttestFormat) {
		errs = append(errs, fmt.Errorf("invalid results attestation format: %q", opts.AttestFormat))
	}

	return errors.Join(errs...)
}

var DefaultVerificationOptions = VerificationOptions{
	EvaluatorOptions: options.Default,

	// DefaultEvaluator the the default eval enfine is the lowest version
	// of CEL available
	DefaultEvaluator: cel.Class,

	// ResultsAttestationPath path to the results attestation
	ResultsAttestationPath: "results.intoto.json",

	// A git object's id and the plain hash it is match each other
	GitDigestEquivalence: true,

	// Context providers, by default we enable the envvar provider
	ContextProviders: []context.Provider{},

	// EnforceExpiration is on to check expiration dates by default
	EnforceExpiration: true,

	// AllowEmptySetChains is set to true. This means that if no subjects
	// result from the selectors, the set passes with the policies softfailed.
	AllowEmptySetChains: true,

	// By default, we attesta results in the ampel format
	AttestFormat: "ampel",

	// Summarize the framework controls in the results
	ComplianceSummary: true,

	// Don't do LazyBlockEval by default
	LazyBlockEval: false,
}

func NewVerificationOptions() VerificationOptions {
	return DefaultVerificationOptions
}

func (vo *VerificationOptions) WithContextProvider(provider context.Provider) *VerificationOptions {
	vo.ContextProviders = append(vo.ContextProviders, provider)
	return vo
}

// verifyArgs returns what an envelope is handed to verify its
// signatures: the keys and, when one is set, the verifier to use in
// place of the shared default.
func (vo *VerificationOptions) verifyArgs(keys []key.PublicKeyProvider) []any {
	args := []any{keys}
	if vo.SignatureVerifier != nil {
		args = append(args, vo.SignatureVerifier)
	}
	return args
}
