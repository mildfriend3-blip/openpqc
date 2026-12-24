package openpqc

# Reference OPA/Rego policy matching OpenPQC built-in NIST IR 8547 profile (SPEC-003).
default decision := "pass"

critical_findings[f] {
    some c in input.cbom.components
    some p in c.properties
    p.name == "openpqc:quantumRisk"
    p.value == "critical"
    f := c.name
}

decision := "fail" {
    count(critical_findings) > 0
}
