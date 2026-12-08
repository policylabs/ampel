// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// helpOf returns what a command prints for the arguments, in a program
// set up the way ampel is.
func helpOf(t *testing.T, sub *cobra.Command, args ...string) string {
	t.Helper()
	root := &cobra.Command{Use: appname}
	sub.PersistentPreRunE = nil
	root.AddCommand(sub)
	installHelp(root)

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{sub.Name()}, args...))
	require.NoError(t, root.Execute())
	return out.String()
}

// The help of verify shows the flags most runs need under their
// headings, and says how many it left out and where they are.
func TestVerifyHelpShowsCommonFlags(t *testing.T) {
	t.Parallel()
	verify, _ := newVerifyCommand()
	help := helpOf(t, verify, "--help")

	for _, want := range []string{
		"Subject Specification:", "Evidence Collection:", "Signing Flags:",
		"--policy ", "--key ", "--pki-trusted-certs", "--signing-key ", "--signing-cert ",
		"--signing-backend", "--sigstore-instance", "--help-all",
	} {
		require.Contains(t, help, want)
	}
	for _, unwanted := range []string{
		"--pki-require-timestamp", "--signing-timestamp", "--signing-cert-chain",
		"--signing-ssh-agent-key", "--sigstore-roots", "--sigstore-oidc-client-id",
		"--sigstore-rekor-append", "--spiffe-socket", "--spiffe-trust-domain",
	} {
		require.NotContains(t, help, unwanted)
	}
	require.Contains(t, help, "16 more flags not shown: keys (4), pki (1), signing (1), sigstore (8), spiffe (2).")
	require.Contains(t, help, "Use --help-all to see them, or --help-all=<group> for those of one group.")
}

// --help-all shows every flag, still under the headings, and
// --help-all=<group> those of one group next to the common ones.
func TestVerifyHelpAll(t *testing.T) {
	t.Parallel()
	verify, _ := newVerifyCommand()
	all := helpOf(t, verify, "--help-all")
	for _, want := range []string{
		"Signing Flags:", "--pki-require-timestamp", "--signing-cert-chain",
		"--sigstore-oidc-client-id", "--spiffe-socket",
	} {
		require.Contains(t, all, want)
	}
	require.NotContains(t, all, "not shown")

	verify, _ = newVerifyCommand()
	pki := helpOf(t, verify, "--help-all=pki")
	require.Contains(t, pki, "--pki-require-timestamp")
	require.NotContains(t, pki, "--spiffe-socket")
	require.Contains(t, pki, "15 more flags not shown: keys (4), signing (1), sigstore (8), spiffe (2).")
}

// The compliance check takes the same sets and gets the same help.
func TestComplianceCheckHelp(t *testing.T) {
	t.Parallel()
	help := helpOf(t, newComplianceCheckCommand(), "--help")
	require.Contains(t, help, "--pki-trusted-certs")
	require.Contains(t, help, "--signing-key ")
	require.NotContains(t, help, "--spiffe-socket")
	require.Contains(t, help, "more flags not shown")
}
