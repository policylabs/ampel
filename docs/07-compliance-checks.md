# Compliance Checks

A policy evaluation says whether a subject meets the policies it was
verified against. A compliance check answers a wider question: does the
subject meet a whole security framework, such as the OpenSSF OSPS Baseline?

`ampel compliance check` answers it from results that already exist. It
evaluates no policy: it takes the definition of a framework and the attested
results of the evaluations run on a subject, and crosses the two. Every
control of the framework gets a status, and the framework gets one overall.

```shell
ampel compliance check --subject sha256:6c3b5f1e... \
    https://example.com/osps-baseline.gemara.yaml results.intoto.json
```

The check needs three things: a framework, a subject and results.

## The Framework

The first argument is the location of the framework definition: a URL, or
the path of a file or of a directory. These formats are read:

- A [gemara](https://github.com/gemaraproj/gemara) control catalog.
- An [OSCAL](https://pages.nist.gov/OSCAL/) catalog, written as JSON.
- An OSCAL profile, written as JSON.

By default every control of the framework is checked. `--profile` narrows
the check to one profile of the framework, for example a maturity level.
Profiles are defined in gemara catalogs, where they are the applicability
groups of the requirements. OSCAL has no such thing inside a document:
there, the profile is a document of its own, and it is the framework.

### OSCAL Profiles

An OSCAL profile is a baseline: it selects controls from the catalogs, or
from the other profiles, it imports, and may alter them. Checking one
checks the controls it selects, under the name of the profile.

```shell
ampel compliance check --subject sha256:6c3b5f1e... \
    https://example.com/baselines/moderate.profile.json results.intoto.json
```

The documents a profile imports are fetched from where it says. A location
that is not absolute is relative to the profile.

- A profile in a file imports from files and from URLs.
- A profile fetched from a URL imports from URLs only, never from the files
  of the machine.

Of what a profile says:

- The selection is followed: all the controls or those listed by id or by
  pattern, with or without the controls nested in them, less the excluded.
- The alterations are applied: what the profile removes from a control,
  and what it adds to it.
- The values it sets for parameters are not written into the text of the
  requirements, and the way it asks to merge what it imports is not
  followed: controls stay in the groups of their catalog.

A requirement has the same identifier in a catalog and in the profiles
made from it, and a control of a catalog is the same one in a profile that
selects it. Results of policies that declare the catalog as the definition
of their framework count in a check of the profile, when the catalog was
fetched from the URL the policies declare. The same goes for the profiles
a profile imports. See
[Matching Results to the Framework](#matching-results-to-the-framework).

## The Subject

`--subject` names what is checked. It is required, and takes a digest
(`sha256:6c3b...`) or the path of a file to hash. Only results about that
subject count: results about anything else are set aside.

## The Results

Results are the attestations of policy evaluations. Three kinds are read:

- The results `ampel verify` attests with `--attest-results`.
- [SLSA Verification Summary Attestations](https://slsa.dev/spec/v1.1/verification_summary) (VSA).
- [Simple Verification Results](https://github.com/in-toto/attestation/blob/main/spec/predicates/svr.md) (SVR).

They can come from two places.

**Files** are given after the framework, or with `-a`/`--attestation`. As
they are handed over by whoever runs the command, they are read even when
unsigned, with a warning.

**Collectors** fetch the results of the subject from where attestations are
stored, with `-c`/`--collector`, using the same init strings as
`ampel verify`:

```shell
ampel compliance check --subject sha256:6c3b5f1e... \
    --collector jsonl:attestations.jsonl --key signer.pub \
    osps-baseline.gemara.yaml
```

Results a collector fetches are only read when their signature verifies.
Give the public keys to verify them with in `-k`/`--key`.

In both cases `--signer` pins the identities results are accepted from.
With any identity pinned, unsigned results are refused wherever they come
from, and so are results signed by someone else.

An attestation that is not read is reported with a warning and counted
under the table. It does not fail the check by itself, but whatever it
would have said is missing.

### Matching Results to the Framework

Policies are tied to controls by their authors, and the results carry
[a summary of them](06-eval-results.md#the-compliance-summary). The check
decides which results speak of the framework in this order:

1. The results declare the definition of their framework, and its URI is
   the one the framework was loaded from, or the URL of a document an
   OSCAL profile imports. A framework read from a file has no URL: give it
   one with `--framework-uri`.
2. The results name the framework by an identifier given in
   `--framework-id` (for example `--framework-id OSPS`), or by the
   identifier of the definition itself.
3. The full label of the control (`OSPS-AC-03`) exists in the framework.
   This is the only way for VSAs and SVRs, which carry labels and nothing
   else.

## How the Status Is Computed

A control is made of requirements. Each requirement takes its status from
the results bound to it:

- When several results speak of the same requirement, the latest result of
  each policy counts. Across policies, any failure fails it.
- A result bound to a control and to none of its requirements counts for
  every requirement of the control that has no result of its own.

| Status | Meaning |
| --- | --- |
| `PASS` | Everything the check asked for passed. |
| `SOFTFAIL` | Something failed in a policy that is not enforced. |
| `FAIL` | A requirement failed. |
| `INCOMPLETE` | The status of a check where nothing failed and something has no results. It is not a pass. |
| `PARTIAL` | Some requirements of a control passed and nothing says the others were evaluated. |
| `NOT_EVALUATED` | Nothing says it was evaluated. |
| `EXCLUDED` | It was left out of the check with `--exclude`. |
| `NOT_APPLICABLE` | The profile does not ask for it. |

Two flags change what is asked for:

- `--exclude` leaves controls or requirements out of the check. They are
  reported as excluded and do not count. Say why after a colon, and
  the report has the reason: `--exclude "OSPS-AC-03:We have no direct
  commits"`. Several separated with commas share the reason, and the flag
  can be repeated.
- `--allow-not-evaluated` lets the check pass with controls that have no
  results, when nothing that was evaluated failed. The report still says
  that not everything was evaluated.

When nothing at all was evaluated the status is `NOT_EVALUATED`, with
either flag or none.

## Output

By default the check is printed as a table: the framework, the status, the
subject and the count of controls by status, followed by a row for each
control and one for each of its requirements, with the policies behind
each status.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ ⬤⬤⬤AMPEL: Compliance Check                                                   │
├────────────────────┬─────────────────────────────────────────────────────────┤
│ Framework          │ Test Framework v1                                       │
├────────────────────┼─────────────────────────────────────────────────────────┤
│ Status             │ ◐ INCOMPLETE                                            │
├────────────────────┼─────────────────────────────────────────────────────────┤
│ Subject            │ sha256:ec5cbb4dfea31ebb0a69499dbdc77dc6655a9faac2c24183 │
│                    │ b0e4dfe378f98684                                        │
├────────────────────┼─────────────────────────────────────────────────────────┤
│ Controls           │ 2 checked: 1 PASS, 1 NOT_EVALUATED                      │
├────────────────────┼─────────────────┬───────────────────────────────────────┤
│ Control            │ Status          │ Details                               │
├────────────────────┼─────────────────┼───────────────────────────────────────┤
│ TEST-AC-01         │ ● PASS          │ Use MFA                               │
│                    │                 │ policy-01                             │
├────────────────────┼─────────────────┼───────────────────────────────────────┤
│   TEST-AC-01.01    │ ● PASS          │ as the control                        │
├────────────────────┼─────────────────┼───────────────────────────────────────┤
│   TEST-AC-01.02    │ ● PASS          │ as the control                        │
├────────────────────┼─────────────────┼───────────────────────────────────────┤
│ TEST-AC-02         │ ○ NOT_EVALUATED │ Protect the main branch               │
├────────────────────┼─────────────────┼───────────────────────────────────────┤
│   TEST-AC-02.01    │ ○ NOT_EVALUATED │ no results                            │
└────────────────────┴─────────────────┴───────────────────────────────────────┘
```

### Attesting the Check

The check can itself be attested: in full, as a report, or as a summary, a
VSA or an SVR.

- `--format report`, `--format vsa` or `--format svr` prints the
  attestation in place of the table.
- `--attest-results` writes it to a file next to whatever is printed.
  `--attest-format` picks `vsa`, the default, `svr` or `report`, and
  `--results-path` the file, `compliance.intoto.json` unless told
  otherwise.
- `--push` stores it in an attestation repository, named as `--collector`
  names them, in the format of `--attest-format`: see
  [pushing the attestation](02-ampel-attestations.md#pushing-the-attestation).
- `--sign` signs the attestation, with the same
  [signing options](06-eval-results.md#signing-the-results-attestations) as `ampel verify`.

#### The Report

The report is the whole of what the check found, in a predicate of type
`https://policylabs.dev/compliance/report/v0`:

- The **framework** checked, with the URI and digest of its definition and
  of the documents it imports, and the profile.
- The **status** of the check, whether it was complete, and the choices
  it was done with: what was excluded and why, if controls with no results were
  allowed, the identifiers the framework was accepted under.
- Every **control** of the framework with its status, and each of its
  requirements with theirs.
- Under each, the **assessments** the status was drawn from: the policy
  that was applied, the attestations it was applied to, the attestation
  of results that says so and who signed it. A failure for lack of the
  attestations a policy reads is marked `inconclusive`.

The subject of the check is the subject of the statement, and AMPEL and
its version are the checker. A report is written whatever the check
found, also when it evaluated nothing.

#### The Summaries

In a VSA or an SVR:

- The **policy** is the definition of the framework: its URI and digest.
  For an OSCAL profile, an SVR also lists the catalogs and the profiles
  it imports, with their digests, in the `imports` annotation of the
  policy. The policy of a VSA is a URI and a digest, with no place for
  them.
- The **input attestations** are the results the check counted.
- The **verified levels** of a VSA, or the properties of an SVR, are the
  controls that passed, written as labels (`OSPS_AC_03`).
- When the whole check passed with nothing left without evaluating or
  excluded, one more level says the subject meets the framework: its identifier and the
  profile checked, in upper case (`OSPS_BASELINE_MATURITY_1`). A check that
  passed with `--allow-not-evaluated` and gaps, or with `--exclude`, claims
  its controls only. A control with a requirement excluded is not claimed
  either: a label has no way to say what was left out.
- The **verification result** of a VSA is `PASSED` for `PASS` and
  `SOFTFAIL`, and `FAILED` for `FAIL` and `INCOMPLETE`.

A check that evaluated nothing is `FAILED` too, unless
`--allow-not-evaluated` was set: then there is no verdict, and it is not
attested as a summary.

The summary of a check is a summary like any other, so it can be the
results of a later check of the same subject. A report is not read as
results.

## Exit Codes

As `ampel verify`, the command exits with zero when the subject passed,
enforced or not (`PASS`, `SOFTFAIL`), and non-zero otherwise: on `FAIL`
and `INCOMPLETE`, when nothing was evaluated or asked for, and on any error.
`--exit-code=false` always exits zero when the check ran.

## Flags

| Flag | Purpose |
| --- | --- |
| `-s`, `--subject` | Subject to check: a digest or the path of a file. Required. |
| `--profile` | Profile or level of the framework to check instead of all of it. |
| `--framework-id` | Identifiers policies name the framework by. |
| `--framework-uri` | Canonical URI of a framework read from a file. |
| `-a`, `--attestation` | Results attestations to read. Admits unsigned. |
| `-c`, `--collector` | Collectors to fetch the results of the subject from. Signed results only. |
| `-k`, `--key` | Public keys to verify signatures with. |
| `--signer` | Signer identities to accept results from. |
| `--exclude` | Controls or requirements to leave out of the check, and why: `ID[,ID...][:REASON]`. Can be repeated. |
| `--allow-not-evaluated` | Let the check pass with controls that have no results. |
| `-f`, `--format` | Output format: `tty`, `report`, `vsa` or `svr`. |
| `--attest-results` | Write the attestation of the check to `--results-path`. |
| `--attest-format` | Format of that attestation: `vsa`, `svr` or `report`. |
| `--results-path` | Path of the attestation of the check. |
| `--push` | Repositories to push the attestation of the check to, in `--attest-format`. Can be repeated. |
| `--sign` | Sign the attestation of the check. |
| `--exit-code` | Exit non-zero when the framework is not met. On by default. |
