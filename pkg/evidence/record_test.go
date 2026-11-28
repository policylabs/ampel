// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// kept returns the origin of an attestation read with its content kept.
func kept(name, digest, content string) *intoto.ResourceDescriptor {
	return &intoto.ResourceDescriptor{
		Name:      name,
		Uri:       "jsonl:evidence.jsonl#" + name,
		Digest:    map[string]string{"sha256": digest},
		Content:   []byte(content),
		MediaType: "application/vnd.in-toto+json",
		Annotations: &structpb.Struct{Fields: map[string]*structpb.Value{
			"note": structpb.NewStringValue(name),
		}},
	}
}

func TestDescriptor(t *testing.T) {
	t.Parallel()
	require.Nil(t, Descriptor(nil))

	origin := kept("scan", "aa", `{"scan":true}`)
	rd := Descriptor(origin)
	require.NotSame(t, origin, rd)
	require.Equal(t, origin.GetName(), rd.GetName())
	require.Equal(t, origin.GetUri(), rd.GetUri())
	require.Equal(t, origin.GetDigest(), rd.GetDigest())
	require.Equal(t, origin.GetContent(), rd.GetContent())
	require.Equal(t, origin.GetMediaType(), rd.GetMediaType())
	require.Equal(t, "scan", rd.GetAnnotations().GetFields()["note"].GetStringValue())

	// An attestation read without its content is referenced by where it
	// came from and its digest, and nothing else.
	origin.Content = nil
	rd = Descriptor(origin)
	require.Equal(t, origin.GetUri(), rd.GetUri())
	require.Empty(t, rd.GetMediaType())
	require.Nil(t, rd.GetAnnotations())
}

// results returns a result set that references three attestations: a scan
// used by two tenets of a policy and by a policy of a group, a VEX document
// used by one tenet, and an SBOM that links the subjects of a chain in a
// policy and in the group.
func results() *papi.ResultSet {
	ref := func(name, digest, content string) *papi.StatementRef {
		return &papi.StatementRef{Type: name, Attestation: Descriptor(kept(name, digest, content))}
	}
	link := func() *papi.ChainedSubject {
		return &papi.ChainedSubject{Link: &papi.ChainedSubjectLink{
			Type: "sbom", Attestation: Descriptor(kept("sbom", "cc", `{"sbom":true}`)),
		}}
	}
	scan := func() *papi.StatementRef { return ref("scan", "aa", `{"scan":true}`) }
	return &papi.ResultSet{
		Results: []*papi.Result{{
			Chain: []*papi.ChainedSubject{link()},
			EvalResults: []*papi.EvalResult{
				{Id: "one", Statements: []*papi.StatementRef{scan(), ref("vex", "bb", `{"vex":true}`)}},
				{Id: "two", Statements: []*papi.StatementRef{scan()}},
			},
		}},
		Groups: []*papi.ResultGroup{{
			Chain: []*papi.ChainedSubject{link()},
			EvalResults: []*papi.BlockEvalResult{{Results: []*papi.Result{{
				EvalResults: []*papi.EvalResult{{Id: "three", Statements: []*papi.StatementRef{scan()}}},
			}}}},
		}},
	}
}

// descriptors returns every descriptor the results reference evidence by,
// in the order they appear.
func descriptors(set *papi.ResultSet) []*intoto.ResourceDescriptor {
	var ret []*intoto.ResourceDescriptor
	collect := func(r *papi.Result) {
		for _, link := range r.GetChain() {
			ret = append(ret, link.GetLink().GetAttestation())
		}
		for _, eval := range r.GetEvalResults() {
			for _, s := range eval.GetStatements() {
				ret = append(ret, s.GetAttestation())
			}
		}
	}
	for _, r := range set.GetResults() {
		collect(r)
	}
	for _, g := range set.GetGroups() {
		for _, link := range g.GetChain() {
			ret = append(ret, link.GetLink().GetAttestation())
		}
		for _, block := range g.GetEvalResults() {
			for _, r := range block.GetResults() {
				collect(r)
			}
		}
	}
	return ret
}

func TestRecordEmbed(t *testing.T) {
	t.Parallel()
	set := results()
	Record(set, true)

	// The content of each attestation travels once, in the first reference
	// to it, whether it is a tenet's or a chain link's.
	carried := map[string]int{}
	for _, rd := range descriptors(set) {
		// Every reference still says which attestation it is
		require.NotEmpty(t, rd.GetDigest())
		require.NotEmpty(t, rd.GetUri())
		if len(rd.GetContent()) == 0 {
			require.Empty(t, rd.GetMediaType())
			require.Nil(t, rd.GetAnnotations())
			continue
		}
		carried[rd.GetName()]++
		require.Equal(t, "application/vnd.in-toto+json", rd.GetMediaType())
		require.NotNil(t, rd.GetAnnotations())
	}
	require.Equal(t, map[string]int{"sbom": 1, "scan": 1, "vex": 1}, carried)

	all := descriptors(set)
	require.Len(t, all, 6)
	require.Equal(t, `{"sbom":true}`, string(all[0].GetContent()), "the chain link of the first policy")
	require.Equal(t, `{"scan":true}`, string(all[1].GetContent()), "the first tenet")
	require.Equal(t, `{"vex":true}`, string(all[2].GetContent()))

	// Settling them again changes nothing
	Record(set, true)
	require.Equal(t, `{"scan":true}`, string(descriptors(set)[1].GetContent()))
}

func TestRecordWithoutEmbed(t *testing.T) {
	t.Parallel()
	set := results()
	Record(set, false)
	for _, rd := range descriptors(set) {
		require.Empty(t, rd.GetContent())
		require.Empty(t, rd.GetMediaType())
		require.Nil(t, rd.GetAnnotations())
		require.NotEmpty(t, rd.GetDigest())
	}
}

// A single result and a group are settled as a set is, and missing pieces
// are no trouble.
func TestRecordShapes(t *testing.T) {
	t.Parallel()
	set := results()
	Record(set.GetResults()[0], true)
	require.Equal(t, `{"scan":true}`, string(set.GetResults()[0].GetEvalResults()[0].GetStatements()[0].GetAttestation().GetContent()))
	require.Empty(t, set.GetResults()[0].GetEvalResults()[1].GetStatements()[0].GetAttestation().GetContent())

	Record(set.GetGroups()[0], true)
	require.Equal(t, `{"sbom":true}`, string(set.GetGroups()[0].GetChain()[0].GetLink().GetAttestation().GetContent()))

	Record(nil, true)
	Record((*papi.Result)(nil), true)
	Record((*papi.ResultGroup)(nil), true)
	Record((*papi.ResultSet)(nil), true)
	Record(&papi.Result{
		Chain:       []*papi.ChainedSubject{{}, nil},
		EvalResults: []*papi.EvalResult{{Statements: []*papi.StatementRef{{}, nil}}, nil},
	}, true)
}
