package openpqc

# Reference OPA/Rego policy matching OpenPQC built-in CNSA 2.0 profile (SPEC-003).
default decision := "pass"

blocking_findings[f] {
    some c in input.cbom.components
    some p in c.properties
    p.name == "openpqc:quantumRisk"
    p.value == "critical"
    f := c.name
}

blocking_findings[f] {
    some c in input.cbom.components
    some p in c.properties
    p.name == "openpqc:quantumRisk"
    p.value == "high"
    f := c.name
}

decision := "fail" {
    count(blocking_findings) > 0
}
