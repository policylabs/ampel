# Finding Policies

Before evaluating anything you need a policy to evaluate. `ampel policy
find` looks for one in a policy index: a searchable description of a
collection of policies, policy sets and policy groups, published next to
the collection.

It answers two questions. *I have this attestation, what can I do with
it?*

```shell
ampel policy find --attestation sbom.intoto.json
```

And *what is there to check this?*

```shell
ampel policy find sbom author
ampel policy find --kind group --control OSPS-VM
```

By default it searches the index of the
[community policies](https://github.com/policylabs/policies).

## Finding Policies for Attestations

A policy says which predicate types it evaluates, and the index records
them. Hand the command attestations and it finds the materials written for
the types of their predicates.

**Files** are given with `-a`/`--attestation`:

```shell
ampel policy find -a scan.intoto.json -a provenance.intoto.jsonl
```

**A subject and its collectors**, named as in `ampel verify`, find what can
be checked about an artifact from the attestations stored for it:

```shell
ampel policy find --subject sha256:6c3b5f1e... \
    --collector jsonl:attestations.jsonl
```

`--subject` takes a hash (`algo:value`) or the path of a file to hash, and
`--collector` the same init strings as `verify`.

**Predicate types** can be named directly with `-t`/`--type`, when there is
no attestation at hand:

```shell
ampel policy find --type https://slsa.dev/provenance/v1
```

The command prints the predicate types it read on stderr. When it is asked
about attestations and finds none, it fails instead of listing every
policy.

The attestations are only read for the type of their predicate, so their
signatures are not verified here. That happens when a policy is evaluated.

### Versions

Predicate types are matched by version. A policy written for
`https://ossf.github.io/osv-schema/results@v1` is found for an attestation
carrying `results@v1.6.7`: the attestation is a more precise version of
what the policy asks for. The separator is not significant, `@v1` and `/v1`
are the same version. A type with no version, or with one that is not a
number, only matches itself.

`--exact-types` turns this off and matches types as they are written.

## Narrowing the Search

Words after the flags are searched in the ID, name, description, path and
tenet titles of each material. A material is found when it has all of
them.

| Flag | Finds materials |
|------|-----------------|
| `--id` | with an ID, exactly |
| `-k, --kind` | of a kind: `policy`, `set` or `group` |
| `--framework` | checking controls of a framework, by its ID |
| `--control` | checking a control, by its label or the start of it: `OSPS-AC-03`, `OSPS-AC`, `OSPS` |
| `--signed` | that are signed |

Flags combine: a material has to meet all of them. A flag given several
values is met by any one.

## Output

The table lists what was found, a line per material:

```
  KIND     ID                     NAME                        REQUIRES     PATH
 ─────────────────────────────────────────────────────────────────────────────────────────────────────
  policy   slsa-has-attestation   SLSA Provenance Available                slsa/has-attestation.json
  policy   slsa-build-point       Expected Build Point        buildPoint   slsa/slsa-build-point.json
  policy   slsa-build-type        Expected Build Type         buildType    slsa/slsa-build-type.json
```

`REQUIRES` names the context values a material has to be given to be
evaluated: pass them to `verify` with `--context`. The table fits the
terminal, shortening names and paths that do not; written to a pipe or a
file it is whole.

`--format uri` writes the locator of each material instead, one per line,
pinned to the commit that was indexed. A locator is what `verify --policy`
takes; `--id` picks one material, where words could find several:

```shell
ampel verify --subject sha256:6c3b5f1e... \
    --policy "$(ampel policy find --format uri --id slsa-build-type)" \
    --context buildType:https://actions.github.io/buildtypes/workflow/v1 \
    --collector jsonl:attestations.jsonl
```

`--format json` writes the index entries of the materials found, with
everything the index knows about them: the predicate types, the controls,
the context values with their types and defaults, what each material pulls
in and what uses it.

## Seeing What a Policy Checks

`ampel policy show` describes one policy, policy set or policy group: what
it is for, what it evaluates and how to run it. `ampel policy view` is
another name for it.

```shell
ampel policy show "$(ampel policy find --format uri --id slsa-build-type)"
ampel policy show my-policy.json
```

The policy is named as `verify --policy` names it: a locator, such as those
`find --format uri` prints, or the path of a file. Policies that a set or a
group pulls in from somewhere else are fetched, so what is shown is what
would be evaluated.

The output has:

- The name of the policy and its **description**. Descriptions are
  markdown, and are rendered in the terminal: emphasis, lists, links and
  code show as such.
- Whether it is **signed**, and by whom.
- The **predicate types** of the attestations it evaluates.
- The **context values** it takes, in a table with the type of each,
  whether it is required, its default and what it is for. The required ones
  come first.
- The framework **controls** it checks.
- Its **checks**: the tenets of a policy with the error each fails with and
  the guidance to fix it, or the policies of a set or a group.
- A **usage** example: an `ampel verify` command line with the policy and a
  `--context` flag for each required value, to complete with your artifact
  and where its attestations are. The command line is never wrapped, so it
  can be pasted.

In a terminal the description is styled for a dark or a light background,
as wide as the terminal up to 100 columns. `--width` sets another width.
Written to a pipe or a file, or with `NO_COLOR` set, it is plain text.

`--format markdown` writes the markdown document the terminal output is
rendered from, which makes a page of documentation for a policy.
`--format json` writes the data: the index entry that describes the policy.

Showing a policy evaluates nothing. A signature is verified when the policy
has one, to report its signers; an unsigned policy is shown all the same.

## The Index

`--index` names the index to search: an OCI reference, or a file. The
default is the latest index of the community policies,
`ghcr.io/policylabs/policies/index:latest`, built and published on every
change to them.

An index tells you which policies to trust with your evaluations, so who
published it matters. The index of the community policies is only read
when it is signed by the workflow that publishes it; there is nothing to
configure. For another index, name the identities allowed to have signed it
with `--index-signer`, in the same format as `--policy-signer`:

```shell
ampel policy find --index registry.example.com/policies/index:latest \
    --index-signer 'sigstore::https://token.actions.githubusercontent.com::https://github.com/example/policies/.github/workflows/index.yaml@refs/heads/main'
```

Without `--index-signer` any other index is read as it is: its signature
is verified when it has one, and an index that is not signed is accepted.
The command prints on stderr the collection and commit the index
describes, and who signed it.

To build an index of your own collection, see `policyctl index build`.

## Flags

| Flag | Meaning |
|------|---------|
| `-a, --attestation` | attestations to find policies for |
| `-s, --subject` | find policies for the attestations of a subject: a hash or the path to a file |
| `-c, --collector` | attestation collectors to fetch the attestations of the subject from |
| `-t, --type` | predicate types to find policies for |
| `--exact-types` | match predicate types as written, not by version |
| `--id` | find the materials with an ID, exactly |
| `-k, --kind` | kinds of material to find: `policy`, `set`, `group` |
| `--framework` | find what checks controls of a framework |
| `--control` | find what checks a control, by label |
| `--signed` | find only signed materials |
| `--index` | policy index to search: an OCI reference or a file |
| `--index-signer` | identities allowed to have signed the index |
| `-f, --format` | output format: `tty`, `json` or `uri` |
