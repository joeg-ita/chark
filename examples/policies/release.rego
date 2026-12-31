# A release must not have serious vulnerabilities, weak cryptography or expired certificates.
# The input is the scan, as in the format chark-json.
package chark

# A rule of its own: "not a.assessment.status in {...}" would be undefined, and not true, for
# what has no assessment.
dismissed(a) if a.assessment.status in {"not_affected", "fixed"}

# What the scan knows not to be affected does not count, nor what is only for development.
affected contains [v, c] if {
	some v in input.vulnerabilities
	some a in v.affects
	not dismissed(a)
	some c in input.components
	c.id == a.component
	object.get(c, "scope", "") != "excluded"
}

deny contains msg if {
	some [v, c] in affected
	v.severity == "critical"
	msg := sprintf("%s in %s %s is critical", [v.id, c.name, object.get(c, "version", "")])
}

deny contains msg if {
	some [v, c] in affected
	v.exploited
	msg := sprintf("%s in %s is known to be exploited", [v.id, c.name])
}

# What was not checked must not look fine.
deny contains "the vulnerabilities were not looked for" if not input.metadata.vulnDB

deny contains msg if {
	some eco in input.metadata.vulnDB.unchecked
	msg := sprintf("no vulnerability data for %s", [eco])
}

deny contains msg if {
	some asset in input.cryptoAssets
	count(object.get(asset, "evidence", [])) > 0
	time.parse_rfc3339_ns(asset.certificate.notAfter) < time.now_ns()
	msg := sprintf("the certificate %s has expired", [asset.name])
}

names[id] := name if some {"id": id, "name": name} in input.cryptoAssets

warn contains msg if {
	some asset in input.pqc.assets
	not asset.linked
	asset.status == "disallowed"
	not asset.harmless # as the project declares: chark context
	msg := sprintf("%s is not allowed any more", [names[asset.asset]])
}
