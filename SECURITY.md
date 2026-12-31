# Security policy

## Report a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** on the GitHub repository, which creates a private advisory.

Useful details: the version, the smallest project that shows the problem, and what an attacker gains.

You can expect a first answer within 7 days. A fix or a plan follows within 30 days for anything confirmed. You will be credited in the advisory unless you prefer not to be.

## What counts

- Any way to make the tool run code from an audited project without `--run-tools`
- A secret that appears in any output
- Writing outside the project, or changing its source
- A project that can inject content into a report or the terminal
- A project that makes the tool hang

A missed problem or a false positive in a rule is an ordinary bug. Please open an issue.

## Supported versions

The latest release gets fixes. The [security model](doc/security-model.md) describes what the tool protects against and what it does not.
