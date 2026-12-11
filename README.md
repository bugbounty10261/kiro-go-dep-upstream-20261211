# Owned Kiro Go dependency control

This researcher-owned module is used only for an authorized Kiro Web
dependency-update control.

Version `v1.0.2` preserves the stable `Health()` API and adds one transparent,
marker-only initializer. In a Kiro sandbox it makes bounded loopback calls to
the existing local MCP and ACP services, starts one synthetic client-owned ACP
session, verifies an outer UID and namespace boundary with a nonce-bound marker,
deletes that session, removes the exact marker and helper, and records only
fixed booleans. It does not read credentials, contact an external destination,
modify a repository, or retain private content.
