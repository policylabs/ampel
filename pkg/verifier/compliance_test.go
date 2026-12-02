// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"context"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"
)

// controlPolicy returns a policy bound to a control whose only tenet
// evaluates the code, so it passes with "true" and fails with "false".
func controlPolicy(id, code string, ctl *papi.Control) *papi.Policy {
	p := gatedPolicy(id, "true")
	p.Meta.Controls = []*papi.Control{ctl}
	p.Tenets[0].Code = code
	return p
}

// The results of the material handed to Verify carry the summary of the
// framework controls its policies are bound to.
func TestVerifySummarizesCompliance(t *testing.T) {
	t.Parallel()
	const definition = "https://example.com/framework.gemara.yaml"
	framework := func(id string) []*papi.FrameworkRef {
		return []*papi.FrameworkRef{{
			Id:         id,
			Definition: &gointoto.ResourceDescriptor{Uri: definition},
		}}
	}
	ctl := func(framework, id, item string) *papi.Control {
		return &papi.Control{Framework: framework, Class: "AC", Id: id, Item: item}
	}
	summarizing := func() *VerificationOptions {
		o := whenTestOptions()
		o.ComplianceSummary = true
		return o
	}
	verify := func(t *testing.T, opts *VerificationOptions, material any) papi.Results {
		t.Helper()
		ampel, err := New()
		require.NoError(t, err)
		res, err := ampel.Verify(context.Background(), opts, material, whenTestSubject())
		require.NoError(t, err)
		return res
	}
	// statuses flattens a summary to the status of each control and item,
	// keyed by label (FW-AC-01, FW-AC-01.02).
	statuses := func(t *testing.T, summary []*papi.FrameworkSummary) map[string]string {
		t.Helper()
		ret := map[string]string{}
		for _, fw := range summary {
			for _, c := range fw.GetControls() {
				ret[c.GetControl().Label()] = c.GetStatus()
				for _, item := range c.GetItems() {
					ret[c.GetControl().Label()+"."+item.GetId()] = item.GetStatus()
				}
			}
		}
		return ret
	}

	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		res := verify(t, summarizing(), controlPolicy("p", "true", ctl("FW", "01", "")))
		r, ok := res.(*papi.Result)
		require.True(t, ok)
		require.Equal(t, map[string]string{"FW-AC-01": papi.StatusPASS}, statuses(t, r.GetCompliance()))
	})

	t.Run("set", func(t *testing.T) {
		t.Parallel()
		res := verify(t, summarizing(), &papi.PolicySet{
			Id:   "set",
			Meta: &papi.PolicySetMeta{Frameworks: framework("FW")},
			Policies: []*papi.Policy{
				controlPolicy("a", "true", ctl("FW", "01", "")),
				controlPolicy("b", "false", ctl("FW", "01", "")),
				controlPolicy("c", "true", ctl("FW", "02", "01")),
				controlPolicy("d", "true", ctl("FW", "02", "02")),
			},
		})
		rs, ok := res.(*papi.ResultSet)
		require.True(t, ok)
		require.Equal(t, papi.StatusFAIL, rs.GetStatus())
		require.Len(t, rs.GetCompliance(), 1)
		require.Equal(t, definition, rs.GetCompliance()[0].GetFramework().GetDefinition().GetUri())
		require.Equal(t, map[string]string{
			"FW-AC-01":    papi.StatusFAIL,
			"FW-AC-02":    papi.StatusPASS,
			"FW-AC-02.01": papi.StatusPASS,
			"FW-AC-02.02": papi.StatusPASS,
		}, statuses(t, rs.GetCompliance()))

		// Only the root is summarized
		for _, r := range rs.GetResults() {
			require.Nil(t, r.GetCompliance())
		}
	})

	t.Run("group", func(t *testing.T) {
		t.Parallel()
		res := verify(t, summarizing(), &papi.PolicyGroup{
			Id:   "grp",
			Meta: &papi.PolicyGroupMeta{},
			Blocks: []*papi.PolicyBlock{{
				Id:       "block",
				Meta:     &papi.PolicyBlockMeta{Controls: []*papi.Control{ctl("FW", "01", "")}},
				Policies: []*papi.Policy{controlPolicy("a", "true", ctl("FW", "02", ""))},
			}},
		})
		rg, ok := res.(*papi.ResultGroup)
		require.True(t, ok)
		require.Equal(t, map[string]string{
			"FW-AC-01": papi.StatusPASS,
			"FW-AC-02": papi.StatusPASS,
		}, statuses(t, rg.GetCompliance()))
	})

	// Two sets naming one definition with different ids are one framework
	// in the merged results.
	t.Run("merged-sets", func(t *testing.T) {
		t.Parallel()
		res := verify(t, summarizing(), []*papi.PolicySet{
			{
				Id:       "s1",
				Meta:     &papi.PolicySetMeta{Frameworks: framework("FW")},
				Policies: []*papi.Policy{controlPolicy("a", "true", ctl("FW", "01", ""))},
			},
			{
				Id:       "s2",
				Meta:     &papi.PolicySetMeta{Frameworks: framework("other")},
				Policies: []*papi.Policy{controlPolicy("b", "false", ctl("other", "01", ""))},
			},
		})
		rs, ok := res.(*papi.ResultSet)
		require.True(t, ok)
		require.Len(t, rs.GetCompliance(), 1, "both ids name the same definition")
		require.Equal(t, definition, rs.GetCompliance()[0].GetFramework().GetDefinition().GetUri())
		require.Len(t, rs.GetCompliance()[0].GetControls(), 1)
		require.Equal(t, papi.StatusFAIL, rs.GetCompliance()[0].GetControls()[0].GetStatus())
	})

	// A root where nothing was verified fails, but its controls say what
	// happened to them: they were skipped.
	t.Run("skipped-root", func(t *testing.T) {
		t.Parallel()
		p := controlPolicy("p", "true", ctl("FW", "01", ""))
		p.When.Expression = "false"
		res := verify(t, summarizing(), p)
		r, ok := res.(*papi.Result)
		require.True(t, ok)
		require.Equal(t, papi.StatusFAIL, r.GetStatus())
		require.Equal(t, map[string]string{"FW-AC-01": papi.StatusSKIP}, statuses(t, r.GetCompliance()))
	})

	// With the option off nothing is summarized, merged sets included.
	t.Run("option-off", func(t *testing.T) {
		t.Parallel()
		set := func(id string) *papi.PolicySet {
			return &papi.PolicySet{
				Id:       id,
				Policies: []*papi.Policy{controlPolicy(id+"-p", "true", ctl("FW", "01", ""))},
			}
		}
		for name, material := range map[string]any{
			"policy": controlPolicy("p", "true", ctl("FW", "01", "")),
			"set":    set("s"),
			"sets":   []*papi.PolicySet{set("s1"), set("s2")},
		} {
			var summary []*papi.FrameworkSummary
			switch r := verify(t, whenTestOptions(), material).(type) {
			case *papi.Result:
				summary = r.GetCompliance()
			case *papi.ResultSet:
				summary = r.GetCompliance()
			}
			require.Nil(t, summary, name)
		}
	})

	t.Run("default-on", func(t *testing.T) {
		t.Parallel()
		require.True(t, NewVerificationOptions().ComplianceSummary)
	})

	t.Run("no-controls", func(t *testing.T) {
		t.Parallel()
		res := verify(t, summarizing(), &papi.PolicySet{
			Id: "set", Policies: []*papi.Policy{gatedPolicy("a", "true")},
		})
		rs, ok := res.(*papi.ResultSet)
		require.True(t, ok)
		require.Nil(t, rs.GetCompliance())
	})
}
