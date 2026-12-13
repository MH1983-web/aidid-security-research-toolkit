# Separation from private projects

This repository is an independent public research project. Its published files consist of newly written tooling, documentation, and synthetic evidence. It does not require access to other repositories.

Implemented boundaries:

- No private repository imports, submodules, deployment hooks, or shared configuration.
- No API keys, account passwords, personal access tokens, or production credentials.
- No real customer logs, raw private captures, or private project source code.
- Core analysis runs locally, without network requests, telemetry, or remote uploads.
- Generated reports and captures are ignored by Git; review commits because ignore rules alone cannot prevent all leaks.
- GitHub Actions uses `contents: read`, disables persisted checkout credentials, and contains no private-repository checkout or secret references.
- Actions are pinned to official commit hashes. Tests run on GitHub-hosted runners, not a shared private self-hosted runner.
- No scheduled deployment, outbound notification, or automatic publishing is configured.

Creating this public repository does not make other repositories public. Its GitHub Actions token is scoped to this repository and is not a credential for private projects. Do not add a broader personal token or organization credential to work around an integration limitation.

These boundaries describe this project's current files; they are not an audit of account-wide GitHub settings or every private repository. Future changes can alter the boundary. Review workflow permissions, dependencies, and staged files before merging them.
