// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"testing"

	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
)

func exact(s string) *sapi.StringMatcher {
	return &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: s}}
}

func fromContext(name string) *sapi.StringMatcher {
	return &sapi.StringMatcher{FromContext: name}
}

func sigstoreID(srcRepoMatch *sapi.StringMatcher) *sapi.Identity {
	return &sapi.Identity{
		Sigstore: &sapi.IdentitySigstore{
			IssuerMatch:              exact("https://token.actions.githubusercontent.com"),
			IdentityMatch:            &sapi.StringMatcher{Kind: &sapi.StringMatcher_Regex{Regex: ".*"}},
			SourceRepositoryUriMatch: srcRepoMatch,
		},
	}
}

func TestResolvePolicyIdentities(t *testing.T) {
	t.Parallel()
	const repo = "https://github.com/myorg/repo"

	t.Run("resolves-source-repo-from-context", func(t *testing.T) {
		t.Parallel()
		in := []*sapi.Identity{sigstoreID(fromContext("source_repo"))}
		out, err := resolvePolicyIdentities(in, map[string]any{"source_repo": repo})
		require.NoError(t, err)
		got := out[0].GetSigstore().GetSourceRepositoryUriMatch()
		require.Equal(t, repo, got.GetExact())
		require.Empty(t, got.GetFromContext())
		// The input must be cloned, not resolved in place.
		require.Equal(t, "source_repo", in[0].GetSigstore().GetSourceRepositoryUriMatch().GetFromContext())
	})

	t.Run("missing-context-fails-closed", func(t *testing.T) {
		t.Parallel()
		_, err := resolvePolicyIdentities(
			[]*sapi.Identity{sigstoreID(fromContext("source_repo"))}, map[string]any{},
		)
		require.Error(t, err)
	})

	t.Run("empty-context-value-fails-closed", func(t *testing.T) {
		t.Parallel()
		_, err := resolvePolicyIdentities(
			[]*sapi.Identity{sigstoreID(fromContext("source_repo"))},
			map[string]any{"source_repo": ""},
		)
		require.Error(t, err)
	})

	t.Run("non-string-context-value-fails-closed", func(t *testing.T) {
		t.Parallel()
		_, err := resolvePolicyIdentities(
			[]*sapi.Identity{sigstoreID(fromContext("source_repo"))},
			map[string]any{"source_repo": 42},
		)
		require.Error(t, err)
	})

	// The signer a policy expects may be named by whoever runs it: the issuer
	// and the identity of a sigstore identity resolve from context too.
	t.Run("resolves-issuer-and-identity-from-context", func(t *testing.T) {
		t.Parallel()
		const (
			issuer   = "https://acme.auth.example.com"
			identity = "serviceaccount:releaser@acme.auth.example.com"
		)
		in := []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
			IssuerMatch:   fromContext("releaser_issuer"),
			IdentityMatch: fromContext("releaser"),
		}}}
		out, err := resolvePolicyIdentities(in, map[string]any{"releaser_issuer": issuer, "releaser": identity})
		require.NoError(t, err)
		ss := out[0].GetSigstore()
		require.Equal(t, issuer, ss.GetIssuerMatch().GetExact())
		require.Empty(t, ss.GetIssuerMatch().GetFromContext())
		require.Equal(t, identity, ss.GetIdentityMatch().GetExact())
		require.Empty(t, ss.GetIdentityMatch().GetFromContext())
		// The input must be cloned, not resolved in place.
		require.Equal(t, "releaser", in[0].GetSigstore().GetIdentityMatch().GetFromContext())

		// The resolved identity admits that signer and no other.
		signed := func(iss, id string) *sapi.SignatureVerification {
			return &sapi.SignatureVerification{
				Verified:   true,
				Identities: []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{Issuer: iss, Identity: id}}},
			}
		}
		require.True(t, signed(issuer, identity).MatchesIdentity(out[0]))
		require.False(t, signed(issuer, "serviceaccount:other@acme.auth.example.com").MatchesIdentity(out[0]))
		require.False(t, signed("https://other.auth.example.com", identity).MatchesIdentity(out[0]))
	})

	// One binding resolved does not let another go missing.
	t.Run("one-of-two-missing-fails-closed", func(t *testing.T) {
		t.Parallel()
		_, err := resolvePolicyIdentities([]*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
			IssuerMatch:   fromContext("releaser_issuer"),
			IdentityMatch: fromContext("releaser"),
		}}}, map[string]any{"releaser_issuer": "https://acme.auth.example.com"})
		require.Error(t, err)
	})

	// from_context is only honored on a sigstore identity's issuer, identity
	// and source repository matchers; on any other matcher it must be rejected
	// (not silently ignored), since a dropped field in unboundMatchers would
	// otherwise leak past the scope check.
	t.Run("from-context-out-of-scope-rejected", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			id   *sapi.Identity
		}{
			{"sigstore-build-config", &sapi.Identity{Sigstore: &sapi.IdentitySigstore{BuildConfigUriMatch: fromContext("x")}}},
			{"sigstore-build-trigger", &sapi.Identity{Sigstore: &sapi.IdentitySigstore{BuildTriggerMatch: fromContext("x")}}},
			{"sigstore-source-ref", &sapi.Identity{Sigstore: &sapi.IdentitySigstore{SourceRepositoryRefMatch: fromContext("x")}}},
			{"key-id", &sapi.Identity{Key: &sapi.IdentityKey{IdMatch: fromContext("x")}}},
			{"spiffe-path", &sapi.Identity{Spiffe: &sapi.IdentitySpiffe{PathMatch: fromContext("x")}}},
			{"outer-matcher", &sapi.Identity{Matchers: []*sapi.Matcher{{Kind: &sapi.Matcher_String_{String_: fromContext("x")}}}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := resolvePolicyIdentities([]*sapi.Identity{tc.id}, map[string]any{"x": "v"})
				require.ErrorIs(t, err, errFromContextScope)
			})
		}
	})

	t.Run("no-from-context-unchanged-and-cloned", func(t *testing.T) {
		t.Parallel()
		in := []*sapi.Identity{sigstoreID(exact(repo))}
		out, err := resolvePolicyIdentities(in, map[string]any{"source_repo": "other"})
		require.NoError(t, err)
		require.Equal(t, repo, out[0].GetSigstore().GetSourceRepositoryUriMatch().GetExact())
		require.NotSame(t, in[0], out[0])
	})

	t.Run("empty-identities", func(t *testing.T) {
		t.Parallel()
		out, err := resolvePolicyIdentities(nil, map[string]any{})
		require.NoError(t, err)
		require.Empty(t, out)
	})
}
