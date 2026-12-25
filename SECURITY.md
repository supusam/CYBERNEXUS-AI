# Security Policy

## Supported use

CYBERNEXUS AI is intended for defensive security work on source code and systems that you own or are explicitly authorized to test.

## Reporting a vulnerability

Please do not publish exploit details, credentials, private customer data, or unpatched vulnerability information in a public issue.

Until a private security contact is configured, do not include sensitive information in GitHub issues. Use a responsible disclosure channel agreed with the project maintainer.

## Safe testing requirements

- Use intentionally vulnerable local fixtures or explicitly authorized targets.
- Keep DAST scope limited to approved hosts and paths.
- Do not run destructive tests against production.
- Run patch generation and test execution in isolated, resource-limited environments.
- Require human review before deployment.
