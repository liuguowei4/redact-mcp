# Security Policy

## Report a vulnerability

[Report a vulnerability privately on GitHub](https://github.com/liuguowei4/redact-mcp/security/advisories/new).
Please keep vulnerability details out of public issues, discussions, and pull requests.

**Use synthetic data only.** Never include real credentials, personal information,
or production logs, even in a private report. If redaction fails, the output may
still contain the original input.

## What to include

- The `redact-mcp` version or commit, Node.js version, and operating system.
- The affected component, such as the SDK, CLI, MCP server, or release workflow.
- Minimal steps to reproduce the issue. For redaction problems, include a
  fictional input, the mode, and any relevant custom patterns.
- The expected and actual results, who could be affected, and the potential impact.

## Supported versions

We prioritize security fixes for the [latest npm release](https://www.npmjs.com/package/redact-mcp).
Reports about older versions are welcome. If you can safely reproduce the issue
on the latest release, please mention that in your report.

## Coordinated disclosure

Please use the private report to discuss the findings with the maintainers and
agree on when to share details publicly. This gives users time to apply a fix
or workaround.
