package compliance.hipaa.lambda_vpc_test

import data.compliance.hipaa.lambda_vpc
import rego.v1

private_subnet := {"address": "aws_subnet.private", "type": "aws_subnet", "expressions": {}}

public_subnet := {"address": "aws_subnet.public", "type": "aws_subnet", "expressions": {"map_public_ip_on_launch": {"constant_value": true}}}

function(subnet_refs) := {
	"address": "aws_lambda_function.intake",
	"type": "aws_lambda_function",
	"expressions": {"vpc_config": [{
		"subnet_ids": {"references": subnet_refs},
		"security_group_ids": {"references": ["aws_security_group.lambda.id", "aws_security_group.lambda"]},
	}]},
}

no_vpc := {"address": "aws_lambda_function.intake", "type": "aws_lambda_function", "expressions": {}}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_private_subnets_pass if {
	count(lambda_vpc.deny) == 0 with input as plan([private_subnet, public_subnet, function(["aws_subnet.private"])])
}

test_no_vpc_config_fails if {
	count(lambda_vpc.deny) == 1 with input as plan([private_subnet, no_vpc])
}

test_public_subnets_fail if {
	count(lambda_vpc.deny) == 1 with input as plan([private_subnet, public_subnet, function(["aws_subnet.public"])])
}
