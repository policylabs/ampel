// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package evidence keeps track of the attestations behind the predicates a
// policy is evaluated on.
//
// A tenet does not always see the predicates of attestations: a policy may
// run them through transformers first, which hand back predicates of their
// own making (an SBOM normalized to another model, a vulnerability report
// with the VEX documents applied). Such a predicate is not an attestation
// and has no origin, so on its own it says nothing of what the verdict
// rests on. A transformer marks what it returns with the predicates it made
// it from, and the results of the evaluation record those.
package evidence

import (
	"reflect"

	"github.com/policylabs/attestation"
)

// derived is a predicate a transformer made, with the predicates it made it
// from. It answers as the predicate it wraps in every other respect.
type derived struct {
	attestation.Predicate
	from []attestation.Predicate
}

// Derive marks a predicate as made from others and returns it. A
// transformer calls it on each predicate it returns in place of its inputs,
// naming the inputs that went into it. Without inputs the predicate is
// returned as it is.
func Derive(pred attestation.Predicate, from ...attestation.Predicate) attestation.Predicate {
	if pred == nil || len(from) == 0 {
		return pred
	}
	return &derived{Predicate: pred, from: from}
}

// Of returns the predicates of the attestations behind a list of
// predicates, in order: each predicate itself when it comes from an
// attestation, or, when a transformer made it, the ones it was made from.
// Predicates made in several steps are traced back to the first inputs, and
// a predicate that is behind several is named once.
func Of(preds ...attestation.Predicate) []attestation.Predicate {
	ret := make([]attestation.Predicate, 0, len(preds))
	seen := map[attestation.Predicate]struct{}{}
	var trace func(attestation.Predicate)
	trace = func(p attestation.Predicate) {
		if p == nil {
			return
		}
		if d, ok := p.(*derived); ok {
			for _, input := range d.from {
				trace(input)
			}
			return
		}
		// Predicates are pointers in practice. One that cannot be a map
		// key is simply not deduplicated.
		if reflect.TypeOf(p).Comparable() {
			if _, ok := seen[p]; ok {
				return
			}
			seen[p] = struct{}{}
		}
		ret = append(ret, p)
	}
	for _, p := range preds {
		trace(p)
	}
	return ret
}
