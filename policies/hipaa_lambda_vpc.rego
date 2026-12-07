# METADATA
# title: GAP-05 - Lambda functions run inside the VPC on private subnets
# description: >-
#   Every aws_lambda_function needs a vpc_config with subnets and a security
#   group. Subnets that assign public IPs on launch don't count as private.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-05
#   severity: high
#   remediation: >-
#     Add a vpc_config block with subnet_ids = aws_subnet.private[*].id and
#     security_group_ids set to a dedicated security group.
package compliance.hipaa.lambda_vpc

import rego.v1

functions contains function if {
	some function in input.configuration.root_module.resources
	function.type == "aws_lambda_function"
}

deny contains msg if {
	some function in functions
	not in_vpc(function)
	msg := sprintf("HIPAA 164.312(e)(1) [GAP-05]: %s doesn't run inside a VPC. Add a vpc_config block with private subnet_ids and security_group_ids.", [function.address])
}

deny contains msg if {
	some function in functions
	some setting in function.expressions.vpc_config
	some ref in setting.subnet_ids.references
	public_subnet(ref)
	msg := sprintf("HIPAA 164.312(e)(1) [GAP-05]: %s uses %s, which assigns public IPs on launch. Use the private subnets.", [function.address, ref])
}

in_vpc(function) if {
	some setting in function.expressions.vpc_config
	set_to_something(setting.subnet_ids)
	set_to_something(setting.security_group_ids)
}

set_to_something(expression) if count(expression.references) > 0

set_to_something(expression) if count(expression.constant_value) > 0

public_subnet(ref) if {
	some subnet in input.configuration.root_module.resources
	subnet.type == "aws_subnet"
	startswith(ref, subnet.address)
	subnet.expressions.map_public_ip_on_launch.constant_value == true
}
