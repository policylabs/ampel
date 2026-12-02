// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"slices"
	"strings"

	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"
)

// The VSA and SVR writers claim controls on behalf of the subject. They
// read them from the compliance summary of the results, where a control
// has one status computed from everything bound to it: a control is
// claimed when that status is PASS. A policy that passed does not earn
// the control when another one bound to it failed.

// passedControls returns the labels, in the form the summary attestations
// use (SLSA_BUILD_LEVEL_3), of the controls of a compliance summary that
// passed.
func passedControls(summary []*papi.FrameworkSummary) []string {
	labels := []string{}
	for _, fw := range summary {
		for _, ctl := range fw.GetControls() {
			if ctl.GetStatus() != papi.StatusPASS {
				continue
			}
			label := strings.ReplaceAll(ctl.GetControl().Label(), "-", "_")
			if label != "" && !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
		}
	}
	return labels
}

// hasSLSAControl reports if any of the labels is of a SLSA track.
func hasSLSAControl(labels []string) bool {
	return slices.ContainsFunc(labels, func(label string) bool {
		return strings.HasPrefix(label, "SLSA_")
	})
}

// resultCompliance returns the compliance summary of a result: the one it
// carries or, when the verifier did not record one, the one computed from
// its controls. The result is not modified.
func resultCompliance(result *papi.Result) []*papi.FrameworkSummary {
	if summary := result.GetCompliance(); summary != nil {
		return summary
	}
	tmp := &papi.Result{
		Status: result.GetStatus(),
		Policy: result.GetPolicy(),
		Meta:   result.GetMeta(),
	}
	tmp.SummarizeCompliance(nil)
	return tmp.GetCompliance()
}

// setCompliance returns the compliance summary of a set: the one it carries
// or, when the verifier did not record one, the one computed from its
// results and groups. The set is not modified.
func setCompliance(set *papi.ResultSet) []*papi.FrameworkSummary {
	if summary := set.GetCompliance(); summary != nil {
		return summary
	}
	return membersCompliance(set, set.GetResults(), set.GetGroups())
}

// membersCompliance summarizes the controls of some of the results and
// groups of a set, against the frameworks the set declares.
func membersCompliance(set *papi.ResultSet, results []*papi.Result, groups []*papi.ResultGroup) []*papi.FrameworkSummary {
	tmp := &papi.ResultSet{
		Meta:    set.GetMeta(),
		Results: results,
		Groups:  groups,
	}
	tmp.SummarizeCompliance()
	return tmp.GetCompliance()
}

// subjectMembers are the results and groups of a set evaluated on one
// subject.
type subjectMembers struct {
	subject attestation.Subject
	results []*papi.Result
	groups  []*papi.ResultGroup
}

// setComplianceBySubject splits the compliance of a set by the subject its
// policies and groups were evaluated on: the summary of those evaluated on
// the subject of the set, and one summary for each other subject, which a
// set reaches by chaining to the dependencies of its own.
func setComplianceBySubject(set *papi.ResultSet) (own []*papi.FrameworkSummary, others [][]*papi.FrameworkSummary) {
	mine := &subjectMembers{subject: set.GetSubject()}
	deps := []*subjectMembers{}
	members := func(subject attestation.Subject) *subjectMembers {
		if attestation.SubjectsMatch(set.GetSubject(), subject) {
			return mine
		}
		for _, dep := range deps {
			if attestation.SubjectsMatch(dep.subject, subject) {
				return dep
			}
		}
		dep := &subjectMembers{subject: subject}
		deps = append(deps, dep)
		return dep
	}
	for _, r := range set.GetResults() {
		m := members(r.GetSubject())
		m.results = append(m.results, r)
	}
	for _, g := range set.GetGroups() {
		m := members(g.GetSubject())
		m.groups = append(m.groups, g)
	}

	// With everything evaluated on the subject of the set, its summary is
	// the one the set carries.
	if len(deps) == 0 {
		return setCompliance(set), nil
	}
	for _, dep := range deps {
		others = append(others, membersCompliance(set, dep.results, dep.groups))
	}
	return membersCompliance(set, mine.results, mine.groups), others
}
