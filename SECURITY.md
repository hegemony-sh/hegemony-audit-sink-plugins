<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Security Policy

Security reports are handled privately. Please do not open a public GitHub issue for vulnerabilities, suspected vulnerabilities, leaked secrets, or exploit details.

This repository holds the audit sink SDK and plugin wheels of [Hegemony](https://github.com/hegemony-sh/hegemony). For vulnerabilities in the platform itself, follow the reporting instructions in the platform's [Security Policy](https://github.com/hegemony-sh/hegemony/blob/main/SECURITY.md).

## Supported versions

Releases of this repository are tagged `vX.Y.Z` and never moved. Each release bumps only the packages that changed (and every plugin when the SDK changes), so packages can skip versions; each package's `CHANGELOG.md` lists its own releases. A security fix is published as a new release from `main`. When a supported Hegemony long-term-support line cannot move to that release, the fix is also released as a patch of the older version, from a [maintenance branch](CONTRIBUTING.md#maintenance-branches). Releases are immutable and are never changed after they are published, so run the newest release, or the one your Hegemony release pins.

The platform pins the exact release it is built against, and its [Security Policy](https://github.com/hegemony-sh/hegemony/blob/main/SECURITY.md#supported-versions) sets which Hegemony versions receive security fixes.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/hegemony-sh/hegemony-audit-sink-plugins/security/advisories/new)
to report a vulnerability in this repository. The HTTPS form keeps the report
private to the reporter and authorized advisory collaborators until publication.
You can also open **Security → Advisories → Report a vulnerability** in this
repository. A GitHub account is required.

If you cannot use GitHub, email [security@hegemony.sh](mailto:security@hegemony.sh)
for initial contact and to arrange a confidential way to share sensitive details.
Do not send sensitive exploit details in unencrypted email or public issues.

Please include as much detail as you can safely share:

- Affected package (`hegemony-audit-sink-sdk` or `hegemony-audit-sink-core`) and, when it applies, the sink type.
- Impact and attack scenario.
- Reproduction steps or proof-of-concept details.
- Affected versions and commits, and the Hegemony version they run in.
- Whether the issue is already public or under active exploitation.
- A safe way to contact you for follow-up.

Reports about the handling of secrets and audit data are in scope. A sink that writes a resolved secret or token to a log or an error message, accepts a raw credential where a secret reference is required, sends audit entries without verifying the receiver's TLS certificate when verification is on, or reports a batch as delivered that the receiver did not accept, is a vulnerability.

Do not include real credentials, collector tokens, client keys or endpoint URLs in a report. Use placeholders and example hosts.

## Response targets

Maintainers aim to follow this timeline:

| Stage | Target |
| --- | --- |
| Acknowledge receipt | 48 hours |
| Initial triage and severity assessment | 7 days |
| Coordinated fix and disclosure target | 90 days |

These targets may vary based on severity, complexity, affected dependencies, maintainer availability, and responsible-disclosure coordination.

## Disclosure process

1. Maintainers acknowledge the report and establish a private coordination channel.
2. Maintainers validate the report, assess severity, and identify affected versions.
3. A fix, mitigation, or advisory is prepared privately.
4. Disclosure timing is coordinated with the reporter when possible.
5. Public details are published after a fix or mitigation is available, or after the coordinated disclosure window expires. The fix ships as a release of this repository, and its release notes link the advisory when there is one.

## Safe harbor

Security research conducted in good faith is welcome. Please avoid privacy violations, service disruption, data destruction, persistence, social engineering, spam, and testing against systems you do not own or do not have permission to test.

## Secrets

If you believe a secret was committed or exposed, report it privately. Do not rotate, use, or test credentials unless they belong to you and you are authorized to do so.
