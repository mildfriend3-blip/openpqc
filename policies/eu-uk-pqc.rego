package openpqc.euuk

import rego.v1

# Reference OPA/Rego policy matching OpenPQC built-in EU/UK PQC roadmap (SPEC-003).
default decision := "pass"

critical_findings contains f if {
	some c in input.cbom.components
	some p in c.properties
	p.name == "openpqc:quantumRisk"
	p.value == "critical"
	f := c.name
}

decision := "fail" if {
	count(critical_findings) > 0
}
