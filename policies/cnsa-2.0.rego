package openpqc.cnsa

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

blocking_findings contains f if {
	some c in input.cbom.components
	some fam in c.properties
	fam.name == "openpqc:family"
	fam.value == "AES"
	some r in c.properties
	r.name == "openpqc:quantumRisk"
	r.value == "medium"
	f := c.name
}

decision := "fail" if {
	count(blocking_findings) > 0
}
