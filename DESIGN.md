# Acme Health Intake API: Capstone Design

I'm making the Acme Health Patient Intake API audit-defensible under the HIPAA Security Rule. I'll close 7 of the 8 starter gaps in Terraform and block 6 of them from coming back with Rego policies. Every merge to `main` deploys through the pipeline and leaves a signed evidence bundle in an Object Lock vault.

## Decisions

| Decision | Choice | Trade-off I accepted |
|---|---|---|
| Primary framework | HIPAA Security Rule. OSCAL cites NIST SP 800-66 Rev. 2, with 45 CFR 164 sections as props. | There's no official HIPAA OSCAL catalog, so the catalog is NIST's HIPAA implementation guide. |
| Region | `us-east-1` | Starter default. The scenario has no data-residency requirement. |
| Account | Single sandbox account | The vault shares an account with the workload it holds evidence for. Production moves it to a separate evidence account. |
| Object Lock | GOVERNANCE, 90-day default retention, encrypted with my KMS key | A principal with `s3:BypassGovernanceRetention` can delete evidence early. I accept that so the sandbox can be torn down. COMPLIANCE is the production setting. |
| Deployment | Apply on merge to `main` | The pipeline holds write access. That access sits on a separate role that only accepts tokens from `refs/heads/main`. Pull requests plan with a read-only role. |
| Gap split | Fix 7 gaps in Terraform. Policies block 6. | GAP-08 is fixed in Terraform only. GAP-06 is partly fixed and documented. |

## Why HIPAA

The workload exists to collect patient intake data, so PHI is in scope from the first request. 7 of the 8 gaps fall under the Technical Safeguards in 164.312: encryption, transmission security, access control, and audit controls. Key custody for GAP-01 and GAP-02 is a HIPAA encryption question before it's a SOC 2 or CMMC one.

## Gap map

| Gap | HIPAA | Terraform fix | Policy |
|---|---|---|---|
| GAP-01: uploads bucket not on a customer-managed key | 164.312(a)(2)(iv) | SSE-KMS with my key | Yes |
| GAP-02: DynamoDB on an AWS-owned key | 164.312(a)(2)(iv) | Table encryption with my key | Yes |
| GAP-03: no TLS-only bucket policy | 164.312(e)(1) | Deny any request where `aws:SecureTransport` is false | Yes |
| GAP-04: no versioning on uploads | 164.308(a)(7) | Versioning on | Yes |
| GAP-05: Lambda outside the VPC | 164.312(e)(1) | `vpc_config` on the starter's private subnets, a dedicated security group, and S3 and DynamoDB gateway endpoints (the private subnets have no NAT gateway) | Yes |
| GAP-06: no reserved concurrency, DLQ, or X-Ray | 164.312(b) | X-Ray active tracing | No |
| GAP-07: `dynamodb:*` and `s3:*` on the Lambda role | 164.312(a)(1) | `dynamodb:PutItem` and `s3:PutObject` only, plus the KMS actions my key requires | Yes |
| GAP-08: no access logs, throttling, or WAF | 164.312(b) | API access logs to CloudWatch and stage throttling | No |

Partial gaps, documented in OSCAL:

- **GAP-06:** A dead-letter queue only applies to asynchronous invocations, and API Gateway calls the Lambda synchronously. The account's Lambda concurrency limit is 10, and AWS keeps at least 10 unreserved, so reserved concurrency can't be set in this account.
- **GAP-08:** AWS WAF doesn't attach to API Gateway HTTP APIs. Stage throttling is the compensating control.

## Layers

1. **Terraform baseline** (`terraform/`): `kms.tf`, `hardening.tf`, `cloudtrail.tf`, `evidence-vault.tf`, `backend.tf`. The state bucket and the 2 pipeline roles sit in `bootstrap/`, which an administrator applies by hand, so the pipeline can't change its own permissions. Both roles reuse the GitHub OIDC provider already in the account.
2. **Policy suite** (`policies/`): 6 Rego policies, each with HIPAA metadata and passing and failing tests.
3. **Pipeline** (`.github/workflows/grc-gate.yml`): plan, policy check, apply on merge, Cosign sign, upload to the vault.
4. **OSCAL** (`oscal/`): component definition and profile, evidence links to vault objects, validated with `trestle`.

## Plan

- **Week 1:** Design. This document.
- **Week 2:** Terraform baseline, applied by hand from a feature branch.
- **Week 3:** Policies, pipeline, 1 green PR and 1 red PR.
- **Week 4:** OSCAL, `WRITEUP.md`, submission.
