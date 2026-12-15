// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carabiner-dev/termtable"
	"github.com/stretchr/testify/require"
)

const (
	showPolicy = `{
  "id": "has-sbom",
  "meta": {
    "name": "Has an SBOM",
    "description": "Checks that an artifact **has an SBOM**.\n\nAccepted formats:\n\n- SPDX\n- CycloneDX",
    "version": 2,
    "assert_mode": "AND",
    "controls": [{"framework": "OSPS", "class": "QA", "id": "02", "title": "Dependencies | are listed"}]
  },
  "context": {
    "strict": {"type": "bool", "default": false},
    "author": {"type": "string", "required": true, "description": "Expected author"},
    "format": {"type": "string", "value": "spdx"}
  },
  "tenets": [
    {
      "title": "An SBOM is there", "code": "true",
      "predicates": {"types": ["https://spdx.dev/Document"]},
      "error": {"message": "No SBOM found", "guidance": "Generate one at build time"}
    },
    {"code": "true", "error": {"message": "No author"}},
    {"code": "true", "error": {"message": "No author"}}
  ]
}`

	showSet = `{
  "id": "sbom-set",
  "meta": {"name": "SBOM checks", "frameworks": [{"id": "OSPS", "name": "OpenSSF Baseline"}]},
  "policies": [
    {"id": "has-sbom", "source": {"location": {"uri": "$/has-sbom.json"}}},
    {
      "id": "inline", "meta": {"name": "Inline check"},
      "tenets": [{"code": "true", "predicates": {"types": ["https://example.com/inline/v1"]}}]
    }
  ]
}`

	showGroup = `{
  "id": "OSPS-QA-02",
  "meta": {"name": "Dependencies are listed", "controls": [{"framework": "OSPS", "class": "QA", "id": "02"}]},
  "blocks": [
    {
      "id": "sbom", "meta": {"assert_mode": "OR"},
      "policies": [{
        "id": "inline", "meta": {"name": "Inline check"},
        "tenets": [{"code": "true", "predicates": {"types": ["https://example.com/inline/v1"]}}]
      }]
    }
  ]
}`
)

// showCollection writes the test materials to a directory made to look
// like a git repository, which the references of the set resolve in.
func showCollection(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o700))
	for name, content := range map[string]string{
		"has-sbom.json": showPolicy, "set.json": showSet, "group.json": showGroup,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	return dir
}

// showOutput runs the command on a file and returns what it wrote.
func showOutput(t *testing.T, opts *policyShowOptions, file string) string {
	t.Helper()
	require.NoError(t, opts.Validate())
	var out bytes.Buffer
	require.NoError(t, opts.Run(file, &out))
	return out.String()
}

func TestPolicyShowMarkdown(t *testing.T) {
	t.Parallel()
	dir := showCollection(t)
	file := filepath.Join(dir, "has-sbom.json")
	doc := showOutput(t, &policyShowOptions{Format: formatMarkdown}, file)

	for _, want := range []string{
		"# Has an SBOM\n\nPolicy `has-sbom`, version 2\n",
		// The description is the author's markdown, as written
		"Checks that an artifact **has an SBOM**.\n\nAccepted formats:\n\n- SPDX\n- CycloneDX\n",
		"- **Signature:** not signed\n",
		"- **Passes when:** all its checks pass\n",
		"## Attestations\n\nEvaluates attestations with predicates of these types:\n\n- `https://spdx.dev/Document`\n",
		// Required values first; a value the policy sets is fixed
		"| `author` | string | yes |  | Expected author |\n" +
			"| `format` | string | no | `spdx` (fixed) |  |\n" +
			"| `strict` | bool | no | `false` |  |\n",
		// A pipe in a title does not break the table
		"| `OSPS-QA-02` | OSPS | Dependencies \\| are listed |\n",
		// A check with no title is named by its error; twins are listed once
		"1. **An SBOM is there**  \n   Fails with: No SBOM found  \n   Generate one at build time\n2. **No author**\n\n",
		"## Usage\n\n```shell\nampel verify --subject <artifact> \\\n" +
			"    --policy " + shellQuote(file) + " \\\n" +
			"    --context 'author:<string>' \\\n" +
			"    --collector <collector>\n```\n",
	} {
		require.Contains(t, doc, want)
	}
	require.NotContains(t, doc, "3. ")
	// Only what is required is in the command line
	require.NotContains(t, doc, "--context 'strict")
}

func TestPolicyShowSetAndGroup(t *testing.T) {
	t.Parallel()
	dir := showCollection(t)

	set := showOutput(t, &policyShowOptions{Format: formatMarkdown}, filepath.Join(dir, "set.json"))
	for _, want := range []string{
		"# SBOM checks\n\nPolicy set `sbom-set`\n",
		// What the policies of the set evaluate and need, the referenced one included
		"- `https://example.com/inline/v1`\n- `https://spdx.dev/Document`\n",
		"| `author` | string | yes |",
		"| `OSPS-QA-02` | OpenSSF Baseline |",
		"## Policies\n\n| Policy | Name |\n|--------|------|\n| `has-sbom` | Has an SBOM |\n| `inline` | Inline check |\n",
		"--context 'author:<string>'",
	} {
		require.Contains(t, set, want)
	}
	require.NotContains(t, set, "## Checks")

	group := showOutput(t, &policyShowOptions{Format: formatMarkdown}, filepath.Join(dir, "group.json"))
	for _, want := range []string{
		"# Dependencies are listed\n\nPolicy group `OSPS-QA-02`\n",
		"## Policies\n\nOne of these has to pass:\n\n| Policy | Name |\n|--------|------|\n| `inline` | Inline check |\n",
	} {
		require.Contains(t, group, want)
	}
	// Nothing is required: no context in the command line
	require.NotContains(t, group, "--context")
}

// Written to something that is not a terminal the document is rendered
// plain, wrapped at the width, with the command line left whole.
func TestPolicyShowRender(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(showCollection(t), strings.Repeat("deep-directory/", 6))
	require.NoError(t, os.MkdirAll(dir, 0o700))
	file := filepath.Join(dir, "has-sbom.json")
	require.NoError(t, os.WriteFile(file, []byte(showPolicy), 0o600))

	const width = 60
	out := showOutput(t, &policyShowOptions{Format: formatTTY, Width: width}, file)
	require.NotContains(t, out, "\x1b[", "no styling outside of a terminal")

	command := "        --policy " + shellQuote(file) + " \\"
	require.Greater(t, len(command), width)
	for _, line := range strings.Split(out, "\n") {
		if line == command {
			continue
		}
		require.LessOrEqual(t, termtable.DisplayWidth(line), width, line)
		require.Equal(t, strings.TrimRight(line, " "), line)
	}
	// A command line that wraps cannot be pasted
	require.Contains(t, out, "\n"+command+"\n")
	require.Contains(t, out, "Has an SBOM")
	require.Contains(t, out, "• SPDX")
	require.True(t, strings.HasSuffix(out, "\n"))
	require.NotContains(t, out, "\n\n\n")
}

func TestPolicyShowJSON(t *testing.T) {
	t.Parallel()
	file := filepath.Join(showCollection(t), "has-sbom.json")
	var entries []struct {
		ID             string   `json:"id"`
		Kind           string   `json:"kind"`
		PredicateTypes []string `json:"predicateTypes"`
	}
	out := showOutput(t, &policyShowOptions{Format: formatJSON}, file)
	require.NoError(t, json.Unmarshal([]byte(out), &entries))
	require.Len(t, entries, 1)
	require.Equal(t, "has-sbom", entries[0].ID)
	require.Equal(t, "MATERIAL_KIND_POLICY", entries[0].Kind)
	require.Equal(t, []string{"https://spdx.dev/Document"}, entries[0].PredicateTypes)
}

func TestPolicyShowErrors(t *testing.T) {
	t.Parallel()
	require.Error(t, (&policyShowOptions{Format: "html"}).Validate())
	require.Error(t, (&policyShowOptions{Format: formatTTY, Width: -1}).Validate())

	var out bytes.Buffer
	err := (&policyShowOptions{Format: formatTTY}).Run(filepath.Join(t.TempDir(), "missing.json"), &out)
	require.ErrorContains(t, err, "reading policy")
	require.Empty(t, out.String())
}

func TestShellQuote(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"policy.json":       "policy.json",
		"dir/policy.json":   "dir/policy.json",
		"git+https://h/r#p": "'git+https://h/r#p'",
		"author:<string>":   "'author:<string>'",
		"it's":              `'it'\''s'`,
		"":                  "''",
	} {
		require.Equal(t, want, shellQuote(in))
	}
}

func TestMarkdownHelpers(t *testing.T) {
	t.Parallel()
	require.Equal(t, "a b c", mdLine(" a\nb\t c "))
	require.Equal(t, `a \| b`, mdCell("a | b"))
	require.Empty(t, mdCode(""))
	require.Equal(t, "`x`", mdCode("x"))
	require.Equal(t, "`` a`b ``", mdCode("a`b"))
}

// The command is under policy, with view as another name for it.
func TestPolicyShowCommand(t *testing.T) {
	t.Parallel()
	cmd := newPolicyShowCommand()
	require.Equal(t, []string{"view"}, cmd.Aliases)
	help := helpOf(t, cmd, "--help")
	require.Contains(t, help, "--format ")
	require.Contains(t, help, "--width ")
}
