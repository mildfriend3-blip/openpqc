package openpqc

import rego.v1

# Reference OPA/Rego policy matching OpenPQC built-in CNSA 2.0 profile (SPEC-003).
default decision := "pass"

blocking_findings contains f if {
	some c in input.cbom.components
	some p in c.properties
	p.name == "openpqc:quantumRisk"
	p.value == "critical"
	f := c.name
}

blocking_findings contains f if {
	some c in input.cbom.components
	some p in c.properties
	p.name == "openpqc:quantumRisk"
	p.value == "high"
	f := c.name
}

decision := "fail" if {
	count(blocking_findings) > 0
}
