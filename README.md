# UIF MCP

This is the public source for UIF’s Morgan connector. It shares [UIF](https://github.com/maldous/uif)'s Linear project, delivery owners and access policies. It has its own Gitflow release history.

The authenticated remote transport in connector.py validates the existing Access identity, limits requests, advertises approved MCP schemas and projects results. UIF owns the versioned port, read adapters, operation journal, request store, approvals and execution. No client gains administrative execution authority through the connector.

Read [the release and validation guide](docs/release.md) for the tested boundary, offline qualification, rollback and receipt rules.
