// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package latest

import (
	"fmt"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	releaseType = "https://example.com/release/v1"
	sbomType    = "https://spdx.dev/Document"

	orderByModified = "timestamp(predicate.data.modifiedAt)"
	keyByName       = "predicate.data.name"
)

// release is a statement about a release: its name, when it last changed
// and a tag to tell the statements apart.
func release(id, name, modifiedAt string) attestation.Predicate {
	data := fmt.Sprintf(`{"id":%q,"name":%q`, id, name)
	if modifiedAt != "" {
		data += fmt.Sprintf(`,"modifiedAt":%q`, modifiedAt)
	}
	return &generic.Predicate{Type: releaseType, Data: []byte(data + "}")}
}

func sbom(id string) attestation.Predicate {
	return &generic.Predicate{Type: sbomType, Data: []byte(fmt.Sprintf(`{"id":%q}`, id))}
}

// ids lists the predicates by their tag, in order.
func ids(t *testing.T, predicates []attestation.Predicate) []string {
	t.Helper()
	out := make([]string, 0, len(predicates))
	for _, p := range predicates {
		value := &structpb.Struct{}
		require.NoError(t, value.UnmarshalJSON(p.GetData()))
		out = append(out, value.GetFields()["id"].GetStringValue())
	}
	return out
}

func initialized(t *testing.T, config map[string]any) *Transformer {
	t.Helper()
	s, err := structpb.NewStruct(config)
	require.NoError(t, err)
	tr := New()
	require.NoError(t, tr.Init(s))
	return tr
}

func TestMutate(t *testing.T) {
	t.Parallel()
	subject := &gointoto.ResourceDescriptor{Name: "example.com/acme/widgets", Digest: map[string]string{"sha256": "abc"}}
	// Two releases, each attested more than once, and an SBOM among them.
	input := func() []attestation.Predicate {
		return []attestation.Predicate{
			release("v1-first", "v1", "2026-12-01T10:00:00Z"),
			sbom("sbom"),
			release("v2-second", "v2", "2026-12-12T08:00:00Z"),
			release("v1-third", "v1", "2026-12-03T10:00:00Z"),
			release("v2-first", "v2", "2026-12-10T08:00:00Z"),
			release("v1-second", "v1", "2026-12-02T10:00:00Z"),
		}
	}

	for _, tc := range []struct {
		name   string
		config map[string]any
		input  []attestation.Predicate
		want   []string
	}{
		{
			name:   "the latest of each group, where the group's first was; other types untouched",
			config: map[string]any{"types": []any{releaseType}, "key": keyByName, "order": orderByModified},
			want:   []string{"v1-third", "sbom", "v2-second"},
		},
		{
			name:   "no key: one group, the latest of all",
			config: map[string]any{"types": []any{releaseType}, "order": orderByModified},
			want:   []string{"v2-second", "sbom"},
		},
		{
			name:   "keep two of each group, the latest first",
			config: map[string]any{"types": []any{releaseType}, "key": keyByName, "order": orderByModified, "keep": 2},
			want:   []string{"v1-third", "v1-second", "sbom", "v2-second", "v2-first"},
		},
		{
			name:   "keep zero keeps them all, ordered",
			config: map[string]any{"types": []any{releaseType}, "key": keyByName, "order": orderByModified, "keep": 0},
			want:   []string{"v1-third", "v1-second", "v1-first", "sbom", "v2-second", "v2-first"},
		},
		{
			name:   "strings order too",
			config: map[string]any{"types": []any{releaseType}, "order": "predicate.data.id"},
			want:   []string{"v2-second", "sbom"},
		},
		{
			name:   "a predicate without an order value never displaces one that has it",
			config: map[string]any{"key": keyByName, "order": orderByModified},
			input: []attestation.Predicate{
				release("undated", "v1", ""),
				release("dated", "v1", "2026-12-01T10:00:00Z"),
				release("unparseable", "v1", "yesterday"),
			},
			want: []string{"dated"},
		},
		{
			name:   "undated predicates go last, as they came",
			config: map[string]any{"order": orderByModified, "keep": 0},
			input: []attestation.Predicate{
				release("undated-a", "v1", ""),
				release("older", "v1", "2026-12-01T10:00:00Z"),
				release("undated-b", "v1", ""),
				release("newer", "v1", "2026-12-02T10:00:00Z"),
			},
			want: []string{"newer", "older", "undated-a", "undated-b"},
		},
		{
			name:   "a tie keeps the order the predicates came in",
			config: map[string]any{"order": orderByModified},
			input: []attestation.Predicate{
				release("first", "v1", "2026-12-01T10:00:00Z"),
				release("second", "v1", "2026-12-01T10:00:00Z"),
			},
			want: []string{"first"},
		},
		{
			name:   "predicates with no key are a group of their own",
			config: map[string]any{"key": "predicate.data.missing", "order": orderByModified},
			input: []attestation.Predicate{
				release("older", "v1", "2026-12-01T10:00:00Z"),
				release("newer", "v2", "2026-12-02T10:00:00Z"),
			},
			want: []string{"newer"},
		},
		{
			name:   "with no types every predicate is ordered; one that lacks the field goes",
			config: map[string]any{"order": orderByModified},
			want:   []string{"v2-second"},
		},
		{
			name:   "the expressions read the subject",
			config: map[string]any{"types": []any{releaseType}, "key": "subject.name + '/' + predicate.data.name", "order": orderByModified},
			want:   []string{"v1-third", "sbom", "v2-second"},
		},
		{
			name:   "a single predicate with no order value is kept: there is nothing to choose",
			config: map[string]any{"order": orderByModified},
			input:  []attestation.Predicate{release("undated", "v1", "")},
			want:   []string{"undated"},
		},
		{
			name:   "nothing of the types: the input as it came",
			config: map[string]any{"types": []any{"https://example.com/other"}, "order": orderByModified},
			want:   []string{"v1-first", "sbom", "v2-second", "v1-third", "v2-first", "v1-second"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := tc.input
			if in == nil {
				in = input()
			}
			before := ids(t, in)
			gotSubject, got, err := initialized(t, tc.config).Mutate(subject, in)
			require.NoError(t, err)
			require.Equal(t, tc.want, ids(t, got))
			require.Same(t, subject, gotSubject)
			// The input slice is the caller's: it is left as it came.
			require.Equal(t, before, ids(t, in))
		})
	}
}

func TestMutateErrors(t *testing.T) {
	t.Parallel()
	t.Run("values that cannot be compared", func(t *testing.T) {
		t.Parallel()
		tr := initialized(t, map[string]any{"order": "predicate.data.id == 'a' ? dyn(1) : dyn('b')"})
		_, _, err := tr.Mutate(nil, []attestation.Predicate{release("a", "v1", ""), release("b", "v1", "")})
		require.ErrorContains(t, err, "cannot be compared")
	})
	t.Run("values that have no order", func(t *testing.T) {
		t.Parallel()
		tr := initialized(t, map[string]any{"order": "predicate.data"})
		_, _, err := tr.Mutate(nil, []attestation.Predicate{release("a", "v1", ""), release("b", "v1", "")})
		require.ErrorContains(t, err, "cannot be")
	})
	t.Run("an expression that gives a value for no predicate", func(t *testing.T) {
		t.Parallel()
		tr := initialized(t, map[string]any{"order": "timestamp(predicate.data.modifedAt)"})
		_, _, err := tr.Mutate(nil, []attestation.Predicate{
			release("a", "v1", "2026-12-01T10:00:00Z"), release("b", "v1", "2026-12-02T10:00:00Z"),
		})
		require.ErrorContains(t, err, "gave a value for none of them")
	})
	t.Run("not initialized", func(t *testing.T) {
		t.Parallel()
		_, _, err := New().Mutate(nil, nil)
		require.Error(t, err)
	})
	t.Run("data that is not an object", func(t *testing.T) {
		t.Parallel()
		tr := initialized(t, map[string]any{"order": orderByModified})
		_, _, err := tr.Mutate(nil, []attestation.Predicate{&generic.Predicate{Type: releaseType, Data: []byte(`[1]`)}})
		require.Error(t, err)
	})
}

func TestInit(t *testing.T) {
	t.Parallel()
	for name, config := range map[string]map[string]any{
		"no order":                          {"key": keyByName},
		"an empty order":                    {"order": ""},
		"an order that is no string":        {"order": 1},
		"an order that does not compile":    {"order": "predicate.data."},
		"an order over an unknown variable": {"order": "predicates[0]"},
		"a key that does not compile":       {"order": orderByModified, "key": "(("},
		"a key that is no string":           {"order": orderByModified, "key": true},
		"types that are no list":            {"order": orderByModified, "types": releaseType},
		"a type that is no string":          {"order": orderByModified, "types": []any{1}},
		"a negative keep":                   {"order": orderByModified, "keep": -1},
		"a fractional keep":                 {"order": orderByModified, "keep": 1.5},
		"a keep that is no number":          {"order": orderByModified, "keep": "1"},
		"an unknown field":                  {"order": orderByModified, "limit": 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := structpb.NewStruct(config)
			require.NoError(t, err)
			require.ErrorIs(t, New().Init(s), ErrConfig)
		})
	}
	// No config at all has no order either.
	require.ErrorIs(t, New().Init(nil), ErrConfig)
}
