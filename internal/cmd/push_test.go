// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/stretchr/testify/require"
)

// pushTestStatement is a bare attestation, as the commands write them when
// they do not sign.
const pushTestStatement = `{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"digest": {"sha256": "ec5cbb4dfea31ebb0a69499dbdc77dc6655a9faac2c24183b0e4dfe378f98684"}}],
  "predicateType": "https://example.com/test/v1",
  "predicate": {"ok": true}
}`

// testStorer is a repository that keeps what is stored in it, or refuses
// to.
type testStorer struct {
	mtx    sync.Mutex
	fail   error
	stored []attestation.Envelope
}

func (s *testStorer) Store(_ context.Context, _ attestation.StoreOptions, envelopes []attestation.Envelope) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.stored = append(s.stored, envelopes...)
	return nil
}

func (s *testStorer) envelopes() []attestation.Envelope {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return append([]attestation.Envelope{}, s.stored...)
}

// registerTestStorers registers a repository type that can store, under a
// name of the test's own, and returns the name and the repositories built
// of it by the string they were built with.
func registerTestStorers(t *testing.T, moniker string, fail map[string]error) func(init string) *testStorer {
	t.Helper()
	var mtx sync.Mutex
	built := map[string]*testStorer{}
	require.NoError(t, collector.RegisterCollectorType(moniker, func(init string) (attestation.Repository, error) {
		mtx.Lock()
		defer mtx.Unlock()
		if _, ok := built[init]; !ok {
			built[init] = &testStorer{fail: fail[init]}
		}
		return built[init], nil
	}))
	t.Cleanup(func() { collector.UnregisterCollectorType(moniker) })
	return func(init string) *testStorer {
		mtx.Lock()
		defer mtx.Unlock()
		return built[init]
	}
}

func TestNewPusher(t *testing.T) {
	t.Parallel()
	registerTestStorers(t, "pushnew", nil)

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		p, err := newPusher(nil)
		require.NoError(t, err)
		require.NoError(t, p.Push(t.Context(), []byte(pushTestStatement)))
	})

	t.Run("storers", func(t *testing.T) {
		t.Parallel()
		p, err := newPusher([]string{"pushnew:one", "pushnew:two"})
		require.NoError(t, err)
		require.Equal(t, []string{"pushnew:one", "pushnew:two"}, p.locations)
	})

	t.Run("unknown-type", func(t *testing.T) {
		t.Parallel()
		_, err := newPusher([]string{"pushnew:one", "nosuchtype:somewhere"})
		require.ErrorContains(t, err, `push location "nosuchtype:somewhere"`)
	})

	// A collector that only reads is refused, by its name
	t.Run("cannot-store", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "attestations.jsonl")
		require.NoError(t, os.WriteFile(path, []byte{}, 0o600))
		_, err := newPusher([]string{"jsonl:" + path})
		require.ErrorContains(t, err, "cannot store attestations")
	})
}

func TestPusherPush(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused")
	storers := registerTestStorers(t, "pushpush", map[string]error{"broken": refused})

	t.Run("every-repository", func(t *testing.T) {
		t.Parallel()
		p, err := newPusher([]string{"pushpush:a", "pushpush:b"})
		require.NoError(t, err)
		require.NoError(t, p.Push(t.Context(), []byte(pushTestStatement)))
		for _, name := range []string{"a", "b"} {
			stored := storers(name).envelopes()
			require.Len(t, stored, 1)
			require.Len(t, stored[0].GetStatement().GetSubjects(), 1)
			require.Equal(t,
				attestation.PredicateType("https://example.com/test/v1"),
				stored[0].GetStatement().GetPredicateType(),
			)
		}
	})

	// The one that fails is named, and the other still gets the attestation
	t.Run("one-fails", func(t *testing.T) {
		t.Parallel()
		p, err := newPusher([]string{"pushpush:broken", "pushpush:c"})
		require.NoError(t, err)
		err = p.Push(t.Context(), []byte(pushTestStatement))
		require.ErrorIs(t, err, refused)
		require.ErrorContains(t, err, `"pushpush:broken"`)
		require.Len(t, storers("c").envelopes(), 1)
	})

	t.Run("not-an-attestation", func(t *testing.T) {
		t.Parallel()
		p, err := newPusher([]string{"pushpush:d"})
		require.NoError(t, err)
		require.Error(t, p.Push(t.Context(), []byte("{")))
		require.Empty(t, storers("d").envelopes())
	})
}
