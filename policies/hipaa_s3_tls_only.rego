# METADATA
# title: GAP-03 - S3 buckets reject requests sent without TLS
# description: >-
#   Every aws_s3_bucket needs a bucket policy that denies s3:* when
#   aws:SecureTransport is false. A policy whose text can't be read until apply
#   (new buckets) raises a warning and is checked on the next plan.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-03
#   severity: high
#   remediation: >-
#     Add an aws_s3_bucket_policy for the bucket with a Deny statement on s3:*
#     under the condition Bool aws:SecureTransport = "false".
package compliance.hipaa.s3_tls_only

import rego.v1

buckets contains bucket.address if {
	some bucket in input.configuration.root_module.resources
	bucket.type == "aws_s3_bucket"
}

bucket_policies contains policy if {
	some policy in input.configuration.root_module.resources
	policy.type == "aws_s3_bucket_policy"
}

deny contains msg if {
	some bucket in buckets
	not has_policy(bucket)
	msg := sprintf("HIPAA 164.312(e)(1) [GAP-03]: %s has no bucket policy, so nothing rejects requests sent without TLS. Add an aws_s3_bucket_policy that denies s3:* when aws:SecureTransport is false.", [bucket])
}

deny contains msg if {
	some policy in bucket_policies
	document := policy_document(policy.address)
	not denies_insecure_transport(document)
	msg := sprintf("HIPAA 164.312(e)(1) [GAP-03]: %s doesn't deny requests sent without TLS. Add a Deny statement on s3:* with the condition Bool aws:SecureTransport = \"false\".", [policy.address])
}

warn contains msg if {
	some policy in bucket_policies
	not policy_known(policy.address)
	msg := sprintf("HIPAA 164.312(e)(1) [GAP-03]: %s can't be read until apply. The TLS-only statement is checked on the next plan.", [policy.address])
}

has_policy(bucket) if {
	some policy in bucket_policies
	bucket in policy.expressions.bucket.references
}

policy_document(address) := json.unmarshal(resource.values.policy) if {
	some resource in input.planned_values.root_module.resources
	resource.address == address
	is_string(resource.values.policy)
}

policy_known(address) if {
	_ := policy_document(address)
}

statements(document) := document.Statement if is_array(document.Statement)

statements(document) := [document.Statement] if is_object(document.Statement)

denies_insecure_transport(document) if {
	some statement in statements(document)
	statement.Effect == "Deny"
	covers_all_s3(statement.Action)
	sprintf("%v", [statement.Condition.Bool["aws:SecureTransport"]]) == "false"
}

covers_all_s3(action) if action in {"s3:*", "*"}

covers_all_s3(actions) if {
	is_array(actions)
	some action in actions
	action in {"s3:*", "*"}
}
