package homelab

test_unmasked_token_denied {
	count(deny_unmasked_secret_variable) == 1 with input as {"__type": "gitlab:index/groupVariable:GroupVariable", "__name": "GITHUB_STATUS_TOKEN", "key": "GITHUB_STATUS_TOKEN", "masked": false}
}

test_unset_mask_denied {
	count(deny_unmasked_secret_variable) == 1 with input as {"__type": "gitlab:index/projectVariable:ProjectVariable", "__name": "x", "key": "AWS_SECRET_ACCESS_KEY"}
}

test_masked_token_allowed {
	count(deny_unmasked_secret_variable) == 0 with input as {"__type": "gitlab:index/groupVariable:GroupVariable", "__name": "x", "key": "GITHUB_STATUS_TOKEN", "masked": true}
}

test_plain_setting_allowed {
	count(deny_unmasked_secret_variable) == 0 with input as {"__type": "gitlab:index/groupVariable:GroupVariable", "__name": "x", "key": "GOPROXY", "masked": false}
}

test_public_project_denied {
	count(deny_public_project) == 1 with input as {"__type": "gitlab:index/project:Project", "__name": "iac", "visibilityLevel": "public"}
}

test_internal_project_allowed {
	count(deny_public_project) == 0 with input as {"__type": "gitlab:index/project:Project", "__name": "iac", "visibilityLevel": "internal"}
}

test_long_ci_token_denied {
	count(deny_long_lived_ci_token) == 1 with input as {"__type": "vault:jwt/authBackendRole:AuthBackendRole", "__name": "r", "roleType": "jwt", "tokenMaxTtl": 86400}
}

test_uncapped_ci_token_denied {
	count(deny_long_lived_ci_token) == 1 with input as {"__type": "vault:jwt/authBackendRole:AuthBackendRole", "__name": "r", "roleType": "jwt"}
}

test_hour_ci_token_allowed {
	count(deny_long_lived_ci_token) == 0 with input as {"__type": "vault:jwt/authBackendRole:AuthBackendRole", "__name": "r", "roleType": "jwt", "tokenMaxTtl": 3600}
}

test_deletable_transit_key_denied {
	count(deny_deletable_transit_key) == 1 with input as {"__type": "vault:transit/secretBackendKey:SecretBackendKey", "__name": "k", "deletionAllowed": true}
}

test_transit_key_allowed {
	count(deny_deletable_transit_key) == 0 with input as {"__type": "vault:transit/secretBackendKey:SecretBackendKey", "__name": "k"}
}

test_oidc_login_role_ignored {
	count(deny_long_lived_ci_token) == 0 with input as {"__type": "vault:jwt/authBackendRole:AuthBackendRole", "__name": "admin", "roleType": "oidc"}
}
