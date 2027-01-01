// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope/bare"
	"github.com/policylabs/collector/statement/intoto"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"
)

// The evidence about a subject is found whichever way it states the id of a
// git object, and the subject itself is left as it was given.
func TestGatherAttestationsGitDigestEquivalence(t *testing.T) {
	t.Parallel()
	const (
		commit       = "93ef1a1a5a955e23cbe0ffacc4db8da11b0cc2e6"
		sha256Commit = "851074691728c479a4c83628de8310eaca792cc7851074691728c479a4c83628"
	)
	about := func(digest map[string]string) attestation.Envelope {
		statement := intoto.NewStatement()
		statement.AddSubject(&gointoto.ResourceDescriptor{Digest: digest})
		return &bare.Envelope{Statement: statement}
	}

	for _, tt := range []struct {
		name            string
		subject, stated map[string]string
		// strict is if the evidence is found without the equivalence,
		// equivalent with it.
		strict, equivalent bool
	}{
		{"a commit given as sha1", map[string]string{"sha1": commit}, map[string]string{"gitCommit": commit}, false, true},
		{"a commit given as gitCommit", map[string]string{"gitCommit": commit}, map[string]string{"sha1": commit}, false, true},
		{"a sha256 commit given as sha256", map[string]string{"sha256": sha256Commit}, map[string]string{"gitCommit": sha256Commit}, false, true},
		{"a sha256 commit given as gitCommit", map[string]string{"gitCommit": sha256Commit}, map[string]string{"sha256": sha256Commit}, false, true},
		{"a tree given as sha1", map[string]string{"sha1": commit}, map[string]string{"gitTree": commit}, false, true},
		{"a blob given as gitBlob", map[string]string{"gitBlob": commit}, map[string]string{"sha1": commit}, false, true},
		{"a tag given as gitTag", map[string]string{"gitTag": commit}, map[string]string{"sha1": commit}, false, true},
		{"a tree is not a commit", map[string]string{"gitCommit": commit}, map[string]string{"gitTree": commit}, false, false},
		{"the same way", map[string]string{"gitCommit": commit}, map[string]string{"gitCommit": commit}, true, true},
		{"an artifact", map[string]string{"sha256": sha256Commit}, map[string]string{"sha256": sha256Commit}, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, equivalence := range []bool{false, true} {
				agent, err := collector.New()
				require.NoError(t, err)
				subject := &gointoto.ResourceDescriptor{Digest: tt.subject}
				given := len(tt.subject)

				opts := NewVerificationOptions()
				opts.GitDigestEquivalence = equivalence
				got, err := (&defaultIplementation{}).GatherAttestations(
					t.Context(), &opts, agent, &papi.Policy{}, subject,
					[]attestation.Envelope{about(tt.stated)},
				)
				require.NoError(t, err)

				want := tt.strict
				if equivalence {
					want = tt.equivalent
				}
				require.Equal(t, want, len(got) == 1, "equivalence: %v", equivalence)
				require.Len(t, subject.GetDigest(), given, "the subject must not be changed")
			}
		})
	}
}

func TestGitDigestEquivalenceIsOnByDefault(t *testing.T) {
	t.Parallel()
	require.True(t, NewVerificationOptions().GitDigestEquivalence)
}
