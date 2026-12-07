# METADATA
# title: GAP-07 - IAM policies grant no wildcard actions
# description: >-
#   Inline and managed IAM policies in this configuration may not allow "*" or a
#   whole service (for example dynamodb:*). A policy whose text can't be read
#   until apply raises a warning and is checked on the next plan.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(1)"
#   gap: GAP-07
#   severity: high
#   remediation: >-
#     List only the actions the workload calls, for example dynamodb:PutItem and
#     s3:PutObject.
package compliance.hipaa.iam_least_privilege

import rego.v1

policy_types := {"aws_iam_role_policy", "aws_iam_policy"}

iam_policies contains resource if {
	some resource in input.planned_values.root_module.resources
	resource.type in policy_types
}

deny contains msg if {
	some resource in iam_policies
	is_string(resource.values.policy)
	document := json.unmarshal(resource.values.policy)
	some statement in statements(document)
	statement.Effect == "Allow"
	some action in actions(statement)
	wildcard(action)
	msg := sprintf("HIPAA 164.312(a)(1) [GAP-07]: %s allows %q, a wildcard action. List only the actions the workload calls, for example dynamodb:PutItem.", [resource.address, action])
}

warn contains msg if {
	some resource in iam_policies
	not policy_readable(resource)
	msg := sprintf("HIPAA 164.312(a)(1) [GAP-07]: %s can't be read until apply. Its actions are checked on the next plan.", [resource.address])
}

policy_readable(resource) if is_string(resource.values.policy)

statements(document) := document.Statement if is_array(document.Statement)

statements(document) := [document.Statement] if is_object(document.Statement)

actions(statement) := statement.Action if is_array(statement.Action)

actions(statement) := [statement.Action] if is_string(statement.Action)

wildcard(action) if action == "*"

wildcard(action) if endswith(action, ":*")
