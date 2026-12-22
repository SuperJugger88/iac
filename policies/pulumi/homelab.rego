package homelab

variable_types := {"gitlab:index/groupVariable:GroupVariable", "gitlab:index/projectVariable:ProjectVariable"}

# A CI/CD variable named like a credential is masked, so job logs never print it.
deny_unmasked_secret_variable[msg] {
	variable_types[input.__type]
	regex.match(`(?i)(SECRET|PASSWORD|TOKEN)`, input.key)
	not input.masked
	msg := sprintf("CI/CD variable '%s' looks like a credential and must be masked", [input.key])
}

# GitLab projects carry the platform's code and CI variables: never public.
deny_public_project[msg] {
	input.__type == "gitlab:index/project:Project"
	input.visibilityLevel == "public"
	msg := sprintf("GitLab project '%s' must not be public", [input.__name])
}

# Tokens that CI jobs get from OpenBao (role type `jwt`; people sign in through `oidc`) live at most an hour.
deny_long_lived_ci_token[msg] {
	input.__type == "vault:jwt/authBackendRole:AuthBackendRole"
	input.roleType == "jwt"
	not ci_token_capped
	msg := sprintf("JWT role '%s' must cap tokenMaxTtl at 3600 seconds", [input.__name])
}

ci_token_capped {
	input.tokenMaxTtl <= 3600
}

# Transit keys encrypt the unseal keyring, state secrets and signatures: deleting one loses that data.
deny_deletable_transit_key[msg] {
	input.__type == "vault:transit/secretBackendKey:SecretBackendKey"
	input.deletionAllowed == true
	msg := sprintf("transit key '%s' must not allow deletion", [input.__name])
}
