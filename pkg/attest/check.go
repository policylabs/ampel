// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	svrpred "github.com/in-toto/attestation/go/predicates/svr/v01"
	v1 "github.com/in-toto/attestation/go/predicates/vsa/v1"
	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	"github.com/policylabs/collector/statement/intoto"
	fwk "github.com/policylabs/compliance"
	v0 "github.com/policylabs/compliance/api/v0"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"sigs.k8s.io/release-utils/version"
)

// The check of a subject against a compliance framework is attested in
// full, as a report, or as a summary: a VSA or an SVR.
//
// The report is the predicate the compliance library defines: every
// control of the framework with its status and the assessments it was
// drawn from, whatever the check found.
//
// Of a summary, the policy is the definition of the framework, the input
// attestations are the results the check read, and the levels are the
// controls of the framework that passed. When the whole check passed, with
// nothing left without evaluating or out of it, one more level names the
// framework and the profile checked.

// formatReport is the name of the format of the full report of a check.
const formatReport = "report"

// ErrNothingChecked is returned when asked to attest as a summary a
// compliance check that evaluated nothing: there is no PASSED or FAILED to
// report.
var ErrNothingChecked = errors.New(
	"a compliance check that evaluated nothing cannot be attested as a VSA or SVR",
)

// ErrCheckFormat is returned when asked to attest a compliance check in a
// format that is not one of CheckFormats.
var ErrCheckFormat = errors.New("a compliance check is attested as a report, a vsa or an svr")

// now is the clock of the attestations of a check, replaced in tests.
var now = time.Now

// checkerVersion returns the version of AMPEL a report says did the check,
// replaced in tests.
var checkerVersion = func() string {
	return version.GetVersionInfo().GitVersion
}

// AttestCheckTo writes to w the attestation of a compliance check, in the
// format chosen with WithFormat: "report", "vsa" or "svr".
func (a *ResultsAttester) AttestCheckTo(w io.Writer, report *fwk.Report, opts ...FnOpt) error {
	o := a.defaults
	for _, fn := range opts {
		fn(&o)
	}
	if report == nil {
		return errors.New("no compliance report to attest")
	}
	if report.Subject == nil || len(report.Subject.Digest) == 0 {
		return errors.New("the compliance report has no subject to attest")
	}
	subject := &gointoto.ResourceDescriptor{
		Name:   report.Subject.Name,
		Uri:    report.Subject.URI,
		Digest: report.Subject.Digest,
	}

	// A report tells of a check whatever it found
	if o.Format == formatReport {
		return writeReportStatement(w, subject, checkReportPredicate(report), o)
	}

	// A summary has only a verdict to give
	verdict := checkVerdict(report)
	if verdict == "" {
		return fmt.Errorf("check status %s: %w", report.Status, ErrNothingChecked)
	}

	switch o.Format {
	case formatVSA:
		return writeVSAStatement(w, subject, checkVSA(report, verdict), o)
	case formatSVR:
		svr, err := checkSVR(report)
		if err != nil {
			return err
		}
		return writeSVRStatement(w, subject, svr, o)
	default:
		return fmt.Errorf("format %q: %w", o.Format, ErrCheckFormat)
	}
}

// AttestCheckToFile writes the attestation of a compliance check to path,
// truncating any existing file. The attestation is rendered in full before
// the file is touched, so a refused or failed attestation leaves no file
// behind.
func (a *ResultsAttester) AttestCheckToFile(path string, report *fwk.Report, opts ...FnOpt) error {
	var buf bytes.Buffer
	if err := a.AttestCheckTo(&buf, report, opts...); err != nil {
		return err
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil { //nolint:gosec // an attestation is meant to be read
		return fmt.Errorf("writing the attestation of the check: %w", err)
	}
	return nil
}

// CheckFormats are the formats a compliance check can be attested in.
var CheckFormats = []string{formatReport, formatSVR, formatVSA}

// checkReportPredicate builds the report of a compliance check as AMPEL
// attests it.
func checkReportPredicate(report *fwk.Report) *v0.Report {
	return report.Predicate(&v0.Checker{Id: ampelVerifierID, Version: checkerVersion()}, now())
}

// writeReportStatement wraps the report of a check into an in-toto
// statement and writes it, signed when the options have a signer.
func writeReportStatement(w io.Writer, subject attestation.Subject, report *v0.Report, o Options) error {
	data, err := protojson.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshaling the report: %w", err)
	}
	statement := intoto.NewStatement(
		intoto.WithPredicate(&generic.Predicate{
			Type:   attestation.PredicateType(v0.PredicateType),
			Parsed: report,
			Data:   data,
		}),
		intoto.WithSubject(&gointoto.ResourceDescriptor{
			Name:   subject.GetName(),
			Uri:    subject.GetUri(),
			Digest: subject.GetDigest(),
		}),
	)
	return WriteStatement(w, statement, o)
}

// checkVSA builds the VSA of a compliance check that ended in a verdict.
func checkVSA(report *fwk.Report, verdict string) *v1.VerificationSummary {
	vsa := &v1.VerificationSummary{
		Verifier:           &v1.VerificationSummary_Verifier{Id: ampelVerifierID},
		TimeVerified:       timestamppb.New(now()),
		ResourceUri:        report.Subject.URI,
		Policy:             &v1.VerificationSummary_Policy{},
		InputAttestations:  subjectsToSummaryInputs(checkInputs(report)),
		VerificationResult: verdict,
		VerifiedLevels:     checkLevels(report),
	}
	// The policy of a VSA is a URI and a digest: it has nowhere to list
	// what the definition imports.
	if report.Framework != nil && report.Framework.Definition != nil {
		vsa.Policy.Uri = report.Framework.Definition.URI
		vsa.Policy.Digest = report.Framework.Definition.Digest
	}
	if hasSLSAControl(vsa.GetVerifiedLevels()) {
		vsa.SlsaVersion = slsaVersion
	}
	return vsa
}

// checkVerdict returns the verdict a summary gives of a check, as a VSA
// writes it. It is empty when there is none to give.
//
// A summary has no word for a check that is incomplete: the subject was not
// shown to meet the framework, so it did not pass. The same goes for one in
// which nothing was evaluated, unless that was allowed: then there is
// nothing to say of it.
func checkVerdict(report *fwk.Report) string {
	status := report.Status
	switch {
	case status == fwk.StatusIncomplete,
		status == fwk.StatusNotEvaluated && !report.Parameters.GetAllowNotEvaluated():
		status = fwk.StatusFail
	}
	return resultStringToSLSAResult(status)
}

// checkSVR builds the SVR of a compliance check.
func checkSVR(report *fwk.Report) (*svrpred.SimpleVerificationResult, error) {
	policy, err := checkPolicy(report)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		policy = &gointoto.ResourceDescriptor{}
	}
	policyAny, err := anypb.New(policy)
	if err != nil {
		return nil, fmt.Errorf("wrapping policy descriptor: %w", err)
	}
	return &svrpred.SimpleVerificationResult{
		Verifier: &svrpred.SimpleVerificationResult_Verifier{
			Id:     ampelVerifierID,
			Policy: policyAny,
		},
		TimeCreated: timestamppb.New(now()),
		Properties:  checkLevels(report),
	}, nil
}

// policyImportsAnnotation is the annotation of the policy of a check that
// lists the documents the definition of the framework imports.
const policyImportsAnnotation = "imports"

// checkPolicy returns the policy of a compliance check: the definition of
// the framework, as it was loaded. Nil when the framework does not say
// where it comes from.
//
// A definition put together from other documents, as an OSCAL profile is
// from the catalogs it selects its controls from, lists them in an
// annotation with their digests: the digest of the profile does not tell
// what the catalogs it names said when the check was done.
func checkPolicy(report *fwk.Report) (*gointoto.ResourceDescriptor, error) {
	if report.Framework == nil || report.Framework.Definition == nil {
		return nil, nil //nolint:nilnil // no policy is not an error
	}
	policy := &gointoto.ResourceDescriptor{
		Uri:    report.Framework.Definition.URI,
		Digest: report.Framework.Definition.Digest,
	}
	if imports := checkPolicyImports(report.Framework.Definition); len(imports) > 0 {
		annotations, err := structpb.NewStruct(map[string]any{policyImportsAnnotation: imports})
		if err != nil {
			return nil, fmt.Errorf("listing the imports of the framework: %w", err)
		}
		policy.Annotations = annotations
	}
	return policy, nil
}

// checkPolicyImports lists the documents the definition of a framework
// imports, at any depth and each one once: the URI of each, when it was
// fetched from one, and its digest.
func checkPolicyImports(source *fwk.Definition) []any {
	imports := []any{}
	seen := []*gointoto.ResourceDescriptor{}
	var walk func(s *fwk.Definition)
	walk = func(s *fwk.Definition) {
		for _, imported := range s.Imports {
			if imported == nil {
				continue
			}
			rd := &gointoto.ResourceDescriptor{Uri: imported.URI, Digest: imported.Digest}
			if (rd.GetUri() != "" || len(rd.GetDigest()) > 0) && !slices.ContainsFunc(seen, func(o *gointoto.ResourceDescriptor) bool {
				return o.GetUri() == rd.GetUri() && maps.Equal(o.GetDigest(), rd.GetDigest())
			}) {
				seen = append(seen, rd)
				entry := map[string]any{}
				if rd.GetUri() != "" {
					entry["uri"] = rd.GetUri()
				}
				if len(rd.GetDigest()) > 0 {
					digest := map[string]any{}
					for algo, value := range rd.GetDigest() {
						digest[algo] = value
					}
					entry["digest"] = digest
				}
				imports = append(imports, entry)
			}
			walk(imported)
		}
	}
	walk(source)
	return imports
}

// checkLevels returns the levels a compliance check earned: a label for
// each control that passed and, when the whole check passed with nothing
// left without evaluating, the label of the framework.
//
// A label is all a reader of a summary has: it cannot say that something
// was left out. So a control with an item excluded from the check gets no
// label, and neither does the framework when anything of it was.
func checkLevels(report *fwk.Report) []string {
	labels := []string{}
	excluded := false
	for _, control := range report.Controls {
		if leavesOut(control) {
			excluded = true
			continue
		}
		if control.Status != fwk.StatusPass || control.Control == nil {
			continue
		}
		label := strings.ReplaceAll(control.Control.ID, "-", "_")
		if label != "" && !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	if report.Status == fwk.StatusPass && report.Complete && !excluded {
		if label := FrameworkLabel(report.Framework, report.Profile); label != "" && !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	return labels
}

// leavesOut reports if a control, or any of its items, was left out of the
// check.
func leavesOut(control *fwk.ControlReport) bool {
	return control.Status == fwk.StatusExcluded ||
		slices.ContainsFunc(control.Items, func(item *fwk.ItemReport) bool {
			return item.Status == fwk.StatusExcluded
		})
}

// FrameworkLabel returns the level that says a subject meets a whole
// framework, or one profile of it: the identifier of the framework and
// the profile in upper case, with anything that is not a letter or a
// digit as an underscore (OSPS_BASELINE_MATURITY_1). It is empty for a
// framework with no identifier.
func FrameworkLabel(framework *fwk.Framework, profile string) string {
	if framework == nil {
		return ""
	}
	label := labelPart(framework.ID)
	if label == "" {
		return ""
	}
	if p := labelPart(profile); p != "" {
		label += "_" + p
	}
	return label
}

// labelPart rewrites an identifier as part of a level label.
func labelPart(id string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(id)) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "_"):
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// checkInputs returns the attestations a compliance check drew its
// outcome from: those that state the assessments it counted, each one once.
func checkInputs(report *fwk.Report) []attestation.Subject {
	inputs := []attestation.Subject{}
	add := func(assessments []*fwk.Assessment) {
		for _, e := range assessments {
			source := e.GetSource().GetAttestation()
			if len(source.GetDigest()) == 0 {
				continue
			}
			input := &gointoto.ResourceDescriptor{
				Uri:    source.GetUri(),
				Digest: source.GetDigest(),
			}
			if !subjectInList(inputs, input) {
				inputs = append(inputs, input)
			}
		}
	}
	for _, control := range report.Controls {
		add(control.Assessments)
		for _, req := range control.Items {
			add(req.Assessments)
		}
	}
	return inputs
}
