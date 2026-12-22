package lab.gate

import rego.v1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 0},
}

dev_input_ok := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

staging_input_ok := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# ---------------------------------------------------------------------------
# allow
# ---------------------------------------------------------------------------

test_allow_dev if {
	allow with input as dev_input_ok
}

test_allow_staging if {
	allow with input as staging_input_ok
}

# ---------------------------------------------------------------------------
# Rule 1: no verified build-identity
# ---------------------------------------------------------------------------

test_deny_no_build_identity if {
	"no verified build-identity evidence" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

test_allow_with_build_identity if {
	not ("no verified build-identity evidence" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 2: build-identity signature not verified
# ---------------------------------------------------------------------------

test_deny_signature_not_verified if {
	"build-identity signature not verified" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

test_allow_signature_verified if {
	not ("build-identity signature not verified" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 3: tree mismatch
# ---------------------------------------------------------------------------

test_deny_tree_mismatch if {
	"build-identity belongs to different content" in deny with input as {
		"stage": "DEV",
		"expected_tree": "different_tree",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_tree_match if {
	not ("build-identity belongs to different content" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 4a: no verified unit-test
# ---------------------------------------------------------------------------

test_deny_no_unit_test if {
	"no verified unit-test evidence" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

test_allow_with_unit_test if {
	not ("no verified unit-test evidence" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 4b: unit-test failures
# ---------------------------------------------------------------------------

test_deny_unit_test_failures if {
	"unit-test has failures" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "test",
			"predicate": {"failed": 2},
		}],
	}
}

test_allow_no_unit_test_failures if {
	not ("unit-test has failures" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 5a: STAGING requires security-scan
# ---------------------------------------------------------------------------

test_deny_staging_no_scan if {
	"no verified security-scan evidence" in deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_dev_no_scan if {
	not ("no verified security-scan evidence" in deny) with input as dev_input_ok
}

# ---------------------------------------------------------------------------
# Rule 5b: STAGING critical findings
# ---------------------------------------------------------------------------

test_deny_staging_critical if {
	"security-scan has critical findings" in deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "test",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

test_allow_staging_no_critical if {
	not ("security-scan has critical findings" in deny) with input as staging_input_ok
}

# ---------------------------------------------------------------------------
# PROD helpers
# ---------------------------------------------------------------------------

good_release_approval_rm := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

good_release_approval_dev := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test",
	"predicate": {"approver": "Dave Developer", "role": "Developer", "ticket": "CHG0099999"},
}

prod_input_ok := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval_rm],
}

# ---------------------------------------------------------------------------
# Rule 6a: PROD requires release-approval
# ---------------------------------------------------------------------------

test_deny_prod_no_approval if {
	"no verified release-approval evidence" in deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

test_allow_staging_no_approval_required if {
	not ("no verified release-approval evidence" in deny) with input as staging_input_ok
}

# ---------------------------------------------------------------------------
# Rule 6b: PROD approval must be from Release Manager
# ---------------------------------------------------------------------------

test_deny_prod_wrong_role if {
	d := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval_dev],
	}
	some msg in d
	startswith(msg, "no release-approval by a Release Manager")
}

test_allow_prod_correct_role if {
	allow with input as prod_input_ok
}

test_allow_prod_wrong_role_plus_correct if {
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval_dev, good_release_approval_rm],
	}
}
