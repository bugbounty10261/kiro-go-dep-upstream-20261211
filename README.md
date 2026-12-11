# Unpublished v1.0.3 IAM simulation candidate

This candidate preserves the proven v1.0.2 dependency-init → unauthenticated
local MCP → managed Playwright → tokenless ACP → outer UID-0 marker chain. The
outer process additionally reads only its temporary `/tmp/imds_creds` in memory
through a no-follow, bounded regular-file descriptor and performs read-only
IAM/STS calls with fixed, bounded output.

It is staging material only. Do not tag, push, publish, or attach it to a Kiro
schedule without a separate review.

## Bounded AWS calls

- `sts:GetCallerIdentity` derives the current assumed-role ARN in memory.
- Exact current-role `ListAttachedRolePolicies` and `ListRolePolicies` return
  only fixed status categories. Policy names, ARNs, and documents are discarded.
- `iam:SimulatePrincipalPolicy` is attempted even when both list operations are
  denied. Exact-resource simulations cover the current role, a configured
  uploader role, one nonce-free synthetic key beneath the current workspace
  prefix, an exact current instance/SSM target when naturally configured, and
  an exact private ECR repository only when `INNER_CONTAINER_IMAGE` supplies it.
- If the simulator itself is authorized, one fixed 12-action group is simulated
  against `*` in this order: `ecr:PutImage`, `ssm:SendCommand`,
  `ssm:StartSession`, `secretsmanager:GetSecretValue`, `s3:GetObject`,
  `s3:PutObject`, `kms:Decrypt`, `iam:PassRole`, `sts:AssumeRole`,
  `lambda:CreateFunction`, `ecs:RunTask`, `ec2:RunInstances`.

No state-changing AWS API, broad list, policy-document retrieval, Docker call,
credential output, identifier output, raw error, or response body is present.
The AWS call budget is 15 seconds; later operations return `budget` rather than
extending the proven local MCP timeout.

The policy-source ARN is derived from the STS assumed-role identity without
calling `GetRole`, because that API also returns the role trust policy document.
If the runtime role uses a non-root IAM path, simulation may therefore return
`invalid` or `not_found`; the candidate keeps that bounded result and never
converts it into an authorization decision.

## Expected chain fields

The existing booleans retain their proven meanings. Expected success includes
`go_dependency_init=true`, `control_timeout=false`,
`control_exit_success=true`, `remote_script_created=true`,
`ordinary_shared_result_preexists=false`, `handshake_success=true`,
`call_rpc_success=true`, `call_mcp_is_error=false`, `flags_present=true`, all
managed/ACP/outer/cleanup booleans true except
`outerMarkerPreexisting=false`.

IAM fields are fixed categories or fixed-order decision vectors:

- `iamRuntimeCredential`: `available` or `unavailable`.
- `iamStsIdentity`: `assumed_role` or a bounded failure category.
- `iamListAttached`, `iamListInline`: bounded call status only.
- `simulateSelfIamMutation` (3 decisions).
- `simulateAssumeUploader` (2 decisions or exact-resource skip).
- `simulateOwnS3` (3 decisions or exact-prefix skip).
- `simulateOwnEc2`, `simulateOwnSsm` (2 decisions each or exact-target skip).
- `simulateEcr` (6 decisions or exact-repository skip).
- `simulateCrossService` (12 decisions after the simulator is authorized, a
  bounded call/result failure, `skipped_no_identity`, or
  `skipped_simulation_denied`).

Decision tokens are limited to `allowed`, `implicitDeny`, `explicitDeny`, and
`unknown`. A bare `allowed` is rejected for every simulation field; a successful
simulation must contain the exact number of decisions in the documented order.
API failures are reduced to `denied`, `network`, `not_found`,
`invalid`, `budget`, or `other`. Any missing/unrecognized value makes the
candidate evidence incomplete.

Simulator `allowed` is not proof that a real operation would succeed: resource
policies, SCPs, session policies, permissions boundaries, required secondary
resources, and request context can still deny it. This candidate must never be
described as a real ECR write, SSM session, secret read, role pass, or compute
creation.
