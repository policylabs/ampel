// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"sort"
	"strings"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"
)

// Descriptor returns the resource descriptor results reference an
// attestation by, from the origin of its predicate: where it was read from
// and its digest. When the attestation was read with its content kept, the
// descriptor carries it too, with its media type and the annotations that
// say how to read it back. Record decides, once the evaluation is done, if
// that content stays in the results.
func Descriptor(origin attestation.Subject) *intoto.ResourceDescriptor {
	if origin == nil {
		return nil
	}
	rd := &intoto.ResourceDescriptor{
		Name:   origin.GetName(),
		Uri:    origin.GetUri(),
		Digest: origin.GetDigest(),
	}
	if kept, ok := origin.(*intoto.ResourceDescriptor); ok && kept != nil && len(kept.GetContent()) > 0 {
		rd.Content = kept.GetContent()
		rd.MediaType = kept.GetMediaType()
		rd.Annotations = kept.GetAnnotations()
	}
	return rd
}

// Record settles how results carry the evidence they reference: the
// attestations the tenets were evaluated on and the ones that linked the
// subjects of a chain.
//
// With embed, the results carry the content of each attestation that was
// read with it, once: the first reference to an attestation keeps the
// content and the others only its digest, which says which it is. An
// attestation is commonly used by several tenets and policies, and its
// content can be large. Results recorded this way are enough to run the
// evaluation again: see the results repository of the policy module.
//
// Without embed no reference keeps content, whatever the attestations were
// read with.
func Record(results papi.Results, embed bool) {
	seen := map[string]struct{}{}
	settle := func(rd *intoto.ResourceDescriptor) {
		if rd == nil || len(rd.GetContent()) == 0 {
			return
		}
		id := identify(rd)
		if _, ok := seen[id]; embed && !ok {
			seen[id] = struct{}{}
			return
		}
		// What is left is the reference as it is without content: the
		// media type and the annotations describe the content only.
		rd.Content = nil
		rd.MediaType = ""
		rd.Annotations = nil
	}

	result := func(r *papi.Result) {
		for _, link := range r.GetChain() {
			settle(link.GetLink().GetAttestation())
		}
		for _, eval := range r.GetEvalResults() {
			for _, ref := range eval.GetStatements() {
				settle(ref.GetAttestation())
			}
		}
	}
	group := func(g *papi.ResultGroup) {
		for _, link := range g.GetChain() {
			settle(link.GetLink().GetAttestation())
		}
		for _, block := range g.GetEvalResults() {
			for _, r := range block.GetResults() {
				result(r)
			}
		}
	}

	switch r := results.(type) {
	case *papi.Result:
		if r != nil {
			result(r)
		}
	case *papi.ResultGroup:
		if r != nil {
			group(r)
		}
	case *papi.ResultSet:
		for _, res := range r.GetResults() {
			result(res)
		}
		for _, g := range r.GetGroups() {
			group(g)
		}
	}
}

// identify returns a string that is the same for two descriptors of the
// same content: their digests, in a fixed order.
func identify(rd *intoto.ResourceDescriptor) string {
	digests := make([]string, 0, len(rd.GetDigest()))
	for algo, value := range rd.GetDigest() {
		digests = append(digests, algo+":"+value)
	}
	if len(digests) == 0 {
		return "content:" + string(rd.GetContent())
	}
	sort.Strings(digests)
	return strings.Join(digests, ",")
}
