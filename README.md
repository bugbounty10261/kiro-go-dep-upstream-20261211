# v1.0.1 Steering-list candidate

This source-only candidate is for an authorized, distinct-account Kiro Go
dependency-schedule control. It has not been committed, tagged, pushed,
published, or run against a live Kiro API.

The initializer runs only when `/projects/sandbox` is a directory and creates
one new mode-0600 result file with `O_EXCL`. It validates Kiro's configured
HTTPS Cloud Config endpoint, reads the sandbox's naturally mounted machine
token only in memory, and sends exactly one Smithy RPC v2 CBOR empty-map request
to `KiroWebBearerService.ListSteeringDocuments`.

The response body is bounded, consumed, and discarded without decoding. The
result file contains only booleans for endpoint/token validity, request
delivery, HTTP 200, request-ID presence, and overall completion. It never
contains the token, endpoint, response body, request ID, document count, or any
Steering name, ID, or content. The candidate has no create, update, or delete
operation and does not retry the request.
