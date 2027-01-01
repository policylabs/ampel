// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package compliance checks a subject against a compliance framework: it
// crosses the definition of the framework with the attested results of the
// policy evaluations run on the subject, and tells which of its controls
// were evaluated and how they ended.
//
// It is the counterpart of the verifier. The verifier evaluates policies
// on evidence and attests the results; a check reads those results, the
// native ones or their summaries (VSAs, SVRs), and answers for a framework
// as a whole. The crossing itself is done by the compliance library
// (github.com/policylabs/compliance): what is here gathers the results
// attestations, decides which of them to trust and hands them over.
package compliance

import (
	"context"
	"errors"
	"fmt"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/filters"
	fwk "github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
	eampel "github.com/policylabs/compliance/assessment/ampel"
	"github.com/policylabs/compliance/assessment/summary"
	"github.com/policylabs/compliance/loader"
	sgsigner "github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/sirupsen/logrus"
)

// ErrNoSubject is the error of a check that is not told what it is of. The
// subject needs a digest: the results are matched to it by digest.
var ErrNoSubject = errors.New("a subject with a digest is required to check compliance")

// Options are the options of a compliance check.
type Options struct {
	// Profile is the profile of the framework to check, empty for the
	// whole framework. A profile that is a level includes those below.
	Profile string

	// FrameworkIDs are the identifiers policies name the framework by
	// (OSPS), for results that do not declare its definition.
	FrameworkIDs []string

	// FrameworkURI is the canonical URI of the framework, for one that
	// is read from a file. Results that declare the definition of their
	// framework are matched to it. A framework read from a URL is known
	// by that URL.
	FrameworkURI string

	// AllowNotEvaluated lets the check pass with controls nothing says
	// were evaluated, where it would be incomplete.
	AllowNotEvaluated bool

	// Exclude lists controls and items of the framework to leave out of
	// the check, with the reason for each. The report has both.
	Exclude []*v0.Exclusion

	// ResultFiles are paths to results attestations to read. A
	// directory is read one level deep.
	ResultFiles []string

	// Results are results attestations already parsed.
	Results []attestation.Envelope

	// IdentityStrings are the signer identities results are accepted
	// from. With any, results that are unsigned or signed by another
	// identity are rejected.
	IdentityStrings []string

	// Keys are the public keys to verify signatures with.
	Keys []key.PublicKeyProvider

	// SignatureVerifier verifies the signatures of the results in place
	// of the verifier shared by every envelope, which is built from the
	// defaults of the signer library. Set it to verify with trust
	// material of your own: the certificates of an organization's PKI,
	// for example.
	SignatureVerifier *sgsigner.Verifier

	// AdmitUnverified admits results that are unsigned, or whose
	// signature cannot be verified, when no signer identity is pinned.
	// It is meant for results a person hands over, in Results and
	// ResultFiles, and only applies to those: results the collectors
	// fetch are never read without a verified signature. Off, the
	// default, only results with a verified signature are read.
	AdmitUnverified bool
}

// The reasons an attestation is rejected for.
const (
	// ReasonUnverified is the reason of an attestation that is unsigned
	// or whose signature could not be verified.
	ReasonUnverified = "unsigned, or its signature could not be verified"

	// ReasonIdentity is the reason of an attestation signed by none of
	// the identities results are accepted from.
	ReasonIdentity = "signed by none of the accepted identities"

	// ReasonNotResults is the reason of an attestation that holds no
	// evaluation results.
	ReasonNotResults = "not evaluation results, a VSA or an SVR"
)

// Rejected is an attestation that was handed to a check and not read.
type Rejected struct {
	// Attestation is what is known of the attestation.
	Attestation *v0.Attestation

	// Reason says why it was not read.
	Reason string
}

// Status is the outcome of a compliance check.
type Status struct {
	// Report tells what the results say of every control of the
	// framework, and of the framework as a whole.
	Report *fwk.Report

	// Assessments are what the results that were read say, all of it: also
	// what is about another subject or another framework. It is what the
	// report was made from, and another one can be made from it, of
	// another profile of the framework for example, without reading the
	// results again.
	Assessments []*fwk.Assessment

	// Rejected are the attestations that were not read.
	Rejected []*Rejected
}

// Checker checks subjects against compliance frameworks.
type Checker struct {
	// Collector fetches the results of the subject of a check from the
	// repositories it is configured with.
	Collector *collector.Agent
}

// New returns a compliance checker.
func New(opts ...FnOpt) (*Checker, error) {
	agent, err := collector.New()
	if err != nil {
		return nil, fmt.Errorf("creating the collector agent: %w", err)
	}
	c := &Checker{Collector: agent}
	for _, fn := range opts {
		if err := fn(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// FnOpt configures a checker.
type FnOpt func(*Checker) error

// WithCollectors adds repositories to fetch the results of a subject from.
func WithCollectors(repos ...attestation.Repository) FnOpt {
	return func(c *Checker) error {
		return c.Collector.AddRepository(repos...)
	}
}

// WithCollectorInits adds repositories to fetch the results of a subject
// from, each from its init string ("type:spec").
func WithCollectorInits(inits ...string) FnOpt {
	return func(c *Checker) error {
		for _, init := range inits {
			if err := c.Collector.AddRepositoryFromString(init); err != nil {
				return fmt.Errorf("adding collector %q: %w", init, err)
			}
		}
		return nil
	}
}

// Check checks a subject against the framework at a location: a URL, or
// the path of a file or of a directory, with a gemara catalog, an OSCAL
// catalog or an OSCAL profile.
func (c *Checker) Check(
	ctx context.Context, opts *Options, location string, subject attestation.Subject,
) (*Status, error) {
	if opts == nil {
		opts = &Options{}
	}
	loadOpts := []loader.Option{}
	if opts.FrameworkURI != "" {
		loadOpts = append(loadOpts, loader.WithURI(opts.FrameworkURI))
	}
	framework, err := loader.Load(ctx, location, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("loading the framework: %w", err)
	}
	return c.CheckFramework(ctx, opts, framework, subject)
}

// CheckFramework checks a subject against a framework.
//
// The results are read from the attestations in the options, and from
// those the collectors of the checker hold for the subject. Each has its
// signature verified first: one that is unsigned or does not verify is
// rejected, and so is one signed by none of the identities the options
// pin. The options can admit unverified results that were handed over,
// never those that were fetched. Attestations of anything else than
// results are rejected when handed over, and left aside when fetched. What
// was rejected is in the status: a check does not fail for it, but what it
// would have said is missing.
func (c *Checker) CheckFramework(
	ctx context.Context, opts *Options, framework *fwk.Framework, subject attestation.Subject,
) (*Status, error) {
	if opts == nil {
		opts = &Options{}
	}
	if framework == nil {
		return nil, errors.New("no framework to check")
	}
	if subject == nil || len(subject.GetDigest()) == 0 {
		return nil, ErrNoSubject
	}

	assessments, rejected, err := c.Collect(ctx, opts, subject)
	if err != nil {
		return nil, err
	}
	status := &Status{Assessments: assessments, Rejected: rejected}

	status.Report, err = fwk.Check(framework, assessments, &fwk.Options{
		Profile: opts.Profile,
		Subject: &fwk.Subject{
			Name:   subject.GetName(),
			URI:    subject.GetUri(),
			Digest: subject.GetDigest(),
		},
		Aliases:           opts.FrameworkIDs,
		AllowNotEvaluated: opts.AllowNotEvaluated,
		Exclude:           opts.Exclude,
	})
	if err != nil {
		return nil, fmt.Errorf("checking the framework: %w", err)
	}
	return status, nil
}

// Collect returns what the results of the evaluations run on a subject
// say: the assessments a check of it is made from, against any framework.
//
// The results are read as CheckFramework says: from the attestations in
// the options and from the collectors of the checker, each with its
// signature verified first. The attestations that were not read are
// returned with the reason.
func (c *Checker) Collect(
	ctx context.Context, opts *Options, subject attestation.Subject,
) ([]*fwk.Assessment, []*Rejected, error) {
	if opts == nil {
		opts = &Options{}
	}
	if subject == nil || len(subject.GetDigest()) == 0 {
		return nil, nil, ErrNoSubject
	}

	handed, err := gather(opts)
	if err != nil {
		return nil, nil, err
	}
	fetched, err := c.fetch(ctx, opts, subject)
	if err != nil {
		return nil, nil, err
	}

	admitted, rejected, err := admit(opts, handed, opts.AdmitUnverified)
	if err != nil {
		return nil, nil, err
	}
	// What a collector fetched is never read without a verified signature
	admittedFetched, rejectedFetched, err := admit(opts, fetched, false)
	if err != nil {
		return nil, nil, err
	}
	admitted = append(admitted, admittedFetched...)
	rejected = append(rejected, rejectedFetched...)

	assessments := []*fwk.Assessment{}
	for _, env := range admitted {
		read, err := readAssessments(env)
		if err != nil {
			if !errors.Is(err, eampel.ErrNotResults) {
				return nil, nil, fmt.Errorf("reading results: %w", err)
			}
			rejected = append(rejected, reject(env, ReasonNotResults))
			continue
		}
		assessments = append(assessments, read...)
	}

	for _, r := range rejected {
		logrus.Warnf("attestation %s not read: %s", describe(r.Attestation), r.Reason)
	}
	return assessments, rejected, nil
}

// gather returns the attestations a check was handed: those already
// parsed, then those in the files.
func gather(opts *Options) ([]attestation.Envelope, error) {
	envelopes := append([]attestation.Envelope{}, opts.Results...)
	if len(opts.ResultFiles) == 0 {
		return envelopes, nil
	}
	parsed, err := envelope.Parsers.ParseFiles(opts.ResultFiles)
	if err != nil {
		return nil, fmt.Errorf("parsing results attestations: %w", err)
	}
	return append(envelopes, parsed...), nil
}

// fetch returns the results attestations the collectors of the checker
// hold for the subject. A checker with no collectors fetches nothing.
//
// The collectors are asked for the attestations of the subject that are
// results or summaries of them. What they return besides is left aside: a
// repository holds much more than results about a subject.
func (c *Checker) fetch(
	ctx context.Context, opts *Options, subject attestation.Subject,
) ([]attestation.Envelope, error) {
	if c.Collector == nil {
		return nil, nil
	}
	c.Collector.AddKeys(opts.Keys...)
	if opts.SignatureVerifier != nil {
		c.Collector.SetVerifier(opts.SignatureVerifier)
	}

	types := map[attestation.PredicateType]struct{}{}
	for _, t := range resultsPredicateTypes() {
		types[t] = struct{}{}
	}
	query := attestation.NewQuery().WithFilter(&filters.PredicateTypeMatcher{PredicateTypes: types})

	fetched, err := c.Collector.FetchAttestationsBySubject(
		ctx, []attestation.Subject{subject}, collector.WithQuery(query),
		// As the verifier looks for evidence by default: results about a
		// commit are found whichever way they state it.
		collector.WithGitDigestEquivalence(true),
	)
	if err != nil {
		if errors.Is(err, collector.ErrNoFetcherConfigured) {
			return nil, nil
		}
		return nil, fmt.Errorf("collecting the results of the subject: %w", err)
	}

	results := make([]attestation.Envelope, 0, len(fetched))
	for _, env := range fetched {
		if env == nil || env.GetStatement() == nil {
			continue
		}
		if _, ok := types[env.GetStatement().GetPredicateType()]; ok {
			results = append(results, env)
		}
	}
	return results, nil
}

// resultsPredicateTypes are the predicate types of the attestations a
// check reads: evaluation results and summaries of them.
func resultsPredicateTypes() []attestation.PredicateType {
	return append(append([]attestation.PredicateType{}, eampel.PredicateTypes...), summary.PredicateTypes...)
}

// admit verifies the signature of each attestation and tells which are to
// be read. It applies the gates of the verifier: an attestation whose
// signature does not verify is only admitted when admitUnverified is set
// and no identity is pinned, and with identities pinned its signer has to
// be one of them.
func admit(
	opts *Options, envelopes []attestation.Envelope, admitUnverified bool,
) (admitted []attestation.Envelope, rejected []*Rejected, err error) {
	identities := make([]*sapi.Identity, 0, len(opts.IdentityStrings))
	for _, spec := range opts.IdentityStrings {
		identity, err := sapi.NewIdentityFromSpec(spec)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid identity %q: %w", spec, err)
		}
		identities = append(identities, identity)
	}

	for _, env := range envelopes {
		if env == nil || env.GetStatement() == nil {
			continue
		}
		verified := false
		args := []any{opts.Keys}
		if opts.SignatureVerifier != nil {
			args = append(args, opts.SignatureVerifier)
		}
		if err := env.Verify(args...); err != nil {
			logrus.Debugf("verifying the signature of an attestation: %v", err)
		} else if v := env.GetVerification(); v != nil {
			verified = v.GetVerified()
		}

		switch {
		case !verified && (len(identities) > 0 || !admitUnverified):
			rejected = append(rejected, reject(env, ReasonUnverified))
		case !verified:
			logrus.Warnf(
				"attestation %s is unsigned or its signature could not be verified; reading it because it was passed explicitly",
				describe(reject(env, "").Attestation),
			)
			admitted = append(admitted, env)
		case len(identities) > 0 && !signedByAny(env.GetVerification(), identities):
			rejected = append(rejected, reject(env, ReasonIdentity))
		default:
			admitted = append(admitted, env)
		}
	}
	return admitted, rejected, nil
}

func signedByAny(v attestation.Verification, identities []*sapi.Identity) bool {
	for _, identity := range identities {
		if v.MatchesIdentity(identity) {
			return true
		}
	}
	return false
}

// readAssessments reads the assessments in an attestation of results or of a
// summary of them. Anything else is not results.
func readAssessments(env attestation.Envelope) ([]*fwk.Assessment, error) {
	if summary.IsSummary(env.GetStatement()) {
		assessments, err := summary.FromEnvelope(env)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", eampel.ErrNotResults, err)
		}
		return assessments, nil
	}
	return eampel.FromEnvelope(env)
}

// reject records an attestation that is not read.
func reject(env attestation.Envelope, reason string) *Rejected {
	att := &v0.Attestation{
		PredicateType: string(env.GetStatement().GetPredicateType()),
	}
	if predicate := env.GetStatement().GetPredicate(); predicate != nil {
		if origin := predicate.GetOrigin(); origin != nil {
			att.Attestation = &gointoto.ResourceDescriptor{
				Uri:    origin.GetUri(),
				Digest: origin.GetDigest(),
			}
		}
	}
	return &Rejected{Attestation: att, Reason: reason}
}

// describe names an attestation in a message.
func describe(att *v0.Attestation) string {
	switch {
	case att.GetAttestation().GetUri() != "":
		return att.GetAttestation().GetUri()
	case att.GetPredicateType() != "":
		return "of type " + att.GetPredicateType()
	default:
		return "of an unknown type"
	}
}
