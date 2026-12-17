# Contributing

Thank you for your interest in Access Key Migration Assistant on AWS.

Please read this document before you report a bug or send a change, so we have everything we need to act on it.

## Reporting bugs and requesting features

Use the repository's issue tracker. Check existing open and recently closed issues first. Please include:

- the Access Key Migration Assistant version (see [VERSION](VERSION)) and the Region you deploy to;
- what you did, what you expected and what happened, with the smallest set of steps that shows it;
- any changes you made to the code or the deploy settings, apart from your own trail bucket and account IDs.

**Never include** access keys, secret values, the `ExternalId`, session tokens, or log extracts that contain any of
them. Replace account IDs with `111122223333`, and show key IDs only by their last four characters.

## Security problems

Do **not** open a public issue for a suspected security problem. Follow [SECURITY.md](SECURITY.md), or report it to
AWS Security through the [vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/).

## Sending a change

Before you start on anything larger than a small fix, open an issue to discuss it: we may already be working on it,
or it may not fit the safety model in [docs/SAFETY.md](docs/SAFETY.md).

1. Work against the latest source on the default branch.
2. Keep the change focused. Do not reformat code you are not changing.
3. Keep read-only the default. A change that can write to a customer account must keep every existing control:
   the `enableWrites` flag, the opt-in role, the tags, the safety gates and the second-person approval.
4. Add or update unit tests. `make test` and `make check` must pass, and `python3 tools/make_release.py --source .
   --check-only` must report no findings.
5. Run the scanners in `tools/run_security_scans.sh` and fix any new high or critical finding.
6. Add a line to [docs/CHANGELOG.md](docs/CHANGELOG.md) that says what changed and why.
7. Add the licence header to any new source file (see [Licensing](#licensing)).
8. Describe the change and how you tested it in the pull request, using the template, and answer
   any review comments.

## Code of Conduct

This project has adopted the Amazon Open Source Code of Conduct: see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Licensing

This project is licensed under the Apache License, Version 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Every pull request includes this statement from the pull request template:

> By submitting this pull request, I confirm that you can use, modify, copy, and redistribute this contribution,
> under the terms of your choice.

### File headers and copyright

Every source file starts with this header, written as a comment in that file's language:

```
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
```

Add it to any new source file. `tools/make_release.py --check-only` reports a source file without it.

You keep the copyright in your contribution. If you or your employer want a copyright notice, keep the existing
lines and add one under them, in each file you changed and in [NOTICE](NOTICE):

```
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

Portions Copyright <year> <your company or name>.
```

### Dependencies

A pull request that adds a dependency must say why it is needed. Every pull request is checked automatically for
new dependencies with a known vulnerability, or with a licence outside the allow list for Apache-2.0 projects. A
dependency under any other licence, or an unusual one, needs a licence review by the maintainers before it can be
merged. If a permissively licensed alternative does the same job, we will ask you to use it. Indirect dependencies
count too.
