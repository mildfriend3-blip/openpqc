package openpqc.tests

import rego.v1

import data.openpqc.cnsa
import data.openpqc.euuk
import data.openpqc.nist

test_nist_allows_pqc_safe_and_high_only if {
	nist.decision == "pass" with input as {"cbom": {"components": [
		{"name": "ML-KEM-768", "properties": [{"name": "openpqc:quantumRisk", "value": "safe"}]},
		{"name": "RSA-2048", "properties": [{"name": "openpqc:quantumRisk", "value": "high"}]},
	]}}
}

test_nist_blocks_critical if {
	nist.decision == "fail" with input as {"cbom": {"components": [
		{"name": "MD5", "properties": [{"name": "openpqc:quantumRisk", "value": "critical"}]},
	]}}
}

test_cnsa_blocks_shor_high_and_aes128 if {
	cnsa.decision == "fail" with input as {"cbom": {"components": [
		{"name": "RSA-2048", "properties": [{"name": "openpqc:quantumRisk", "value": "high"}]},
	]}}
	cnsa.decision == "fail" with input as {"cbom": {"components": [
		{"name": "AES-128", "properties": [
			{"name": "openpqc:family", "value": "AES"},
			{"name": "openpqc:quantumRisk", "value": "medium"},
		]},
	]}}
	cnsa.decision == "pass" with input as {"cbom": {"components": [
		{"name": "ML-KEM-1024", "properties": [{"name": "openpqc:quantumRisk", "value": "safe"}]},
	]}}
}

test_euuk_blocks_critical if {
	euuk.decision == "fail" with input as {"cbom": {"components": [
		{"name": "SHA-1", "properties": [{"name": "openpqc:quantumRisk", "value": "critical"}]},
	]}}
}
