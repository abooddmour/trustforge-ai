package trustforge.gate

import rego.v1

# Fail-closed PASS/REVIEW/BLOCK. Mirrors src/trustforge/policy.py (parity tested).
# input: {head_sha, agents_ok, claims: [{status, severity, evidence_shas: [..]}]}

default decision := "BLOCK"

high := {"high", "critical"}

bound(c) if {
	count(c.evidence_shas) > 0
	every s in c.evidence_shas {
		s == input.head_sha
	}
}

# every non-rejected claim keeps the gate off PASS, bound or not
live contains c if {
	some c in input.claims
	c.status != "REJECTED"
}

healthy if {
	input.head_sha != ""
	input.agents_ok == true
}

block if {
	some c in live
	bound(c)
	c.status == "VERIFIED"
	c.severity in high
}

decision := "BLOCK" if {
	healthy
	block
}

decision := "REVIEW" if {
	healthy
	not block
	count(live) > 0
}

decision := "PASS" if {
	healthy
	count(live) == 0
}
