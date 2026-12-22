# Security policy

TrustForge AI is a security tool, so reports about its own weaknesses are especially welcome.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open [this repository's security advisories](https://github.com/abooddmour/trustforge-ai/security/advisories/new) and choose **Report a vulnerability**. Do not open a public issue for a security problem. GitHub's guide to [privately reporting a vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) explains the steps.

Useful details:

- what an attacker can do (for example, make the gate answer PASS for a vulnerable change, or make a model follow instructions hidden in a pull request);
- the smallest pull request, file or input that shows it;
- the commit SHA you tested.

You can expect a first answer within 7 days and a fix or a plan within 30 days. Please allow up to 90 days before public disclosure. Fixed issues are credited in the release notes unless you prefer otherwise.

## Scope

In scope: anything that makes the gate fail open, lets pull request content act as instructions, lets evidence from another commit or another file count, escapes the PR comment rendering, or leaks a secret.

Out of scope: findings in the deliberately vulnerable files under `samples/`, and the known limits listed in the [threat model](docs/THREAT_MODEL.md) (for example, the test sandbox is not a security boundary).

## Supported versions

Only the latest commit on `main` and the latest release receive fixes.
