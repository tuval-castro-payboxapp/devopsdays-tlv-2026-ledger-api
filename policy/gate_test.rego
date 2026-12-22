package lab.gate

import rego.v1

# -- helpers --

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 2},
}

base_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

# -- build-identity rules --

test_allow_dev if {
	allow with input as base_input
}

test_deny_no_build_identity if {
	d := deny with input as object.union(base_input, {"evidence": [good_unit_test]})
	"no verified build-identity" in d
}

test_deny_signature_not_verified if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	d := deny with input as object.union(base_input, {"evidence": [bad, good_unit_test]})
	"build-identity signature not verified" in d
}

test_deny_wrong_tree if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": true, "tree": "wrong"}})
	d := deny with input as object.union(base_input, {"evidence": [bad, good_unit_test]})
	"build-identity belongs to different content" in d
}

# -- unit-test rules --

test_deny_no_unit_test if {
	d := deny with input as object.union(base_input, {"evidence": [good_build_identity]})
	"no verified unit-test" in d
}

test_deny_unit_test_failures if {
	bad := object.union(good_unit_test, {"predicate": {"failed": 1, "passed": 9}})
	d := deny with input as object.union(base_input, {"evidence": [good_build_identity, bad]})
	"unit-test has failures" in d
}

# -- security-scan rules (STAGING only) --

test_deny_staging_no_scan if {
	inp := {"stage": "STAGING", "expected_tree": "abc123", "evidence": [good_build_identity, good_unit_test]}
	d := deny with input as inp
	"no verified security-scan" in d
}

test_allow_staging_with_scan if {
	inp := {"stage": "STAGING", "expected_tree": "abc123", "evidence": [good_build_identity, good_unit_test, good_security_scan]}
	allow with input as inp
}

test_deny_staging_critical if {
	bad_scan := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	inp := {"stage": "STAGING", "expected_tree": "abc123", "evidence": [good_build_identity, good_unit_test, bad_scan]}
	d := deny with input as inp
	"security-scan has critical findings" in d
}

test_no_scan_rule_on_dev if {
	inp := object.union(base_input, {"stage": "DEV"})
	not "no verified security-scan" in deny with input as inp
}
