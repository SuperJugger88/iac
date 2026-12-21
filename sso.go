package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/jwt"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumiverse/pulumi-zitadel/sdk/go/zitadel"
)

type samlClientSpec struct {
	Name     string `json:"name"`
	EntityID string `json:"entityId"`
	AcsURL   string `json:"acsUrl"`
}

type ssoInputs struct {
	zitadelDomain         string
	zitadelJwtProfileJSON pulumi.StringInput
	orgID                 string
	internalDomain        string
	openbaoProvider       *vault.Provider
	kvMountPath           pulumi.StringInput
	rootCaCert            pulumi.StringInput
	samlApps              []samlClientSpec
}

type ssoOutputs struct {
	kargoClientID pulumi.StringOutput
	// Zitadel OIDC client of Artifact Keeper, registered there by artifactkeeper.go.
	artifactKeeperClientID     pulumi.StringOutput
	artifactKeeperClientSecret pulumi.StringOutput
}

// Zitadel project roles, emitted as the flat `groups` claim that Artifact Keeper and Argo CD map to groups.
const (
	roleAdmins     = "platform-admins"
	roleDevelopers = "developers"
)

// Zitadel puts project roles under `urn:zitadel:iam:org:project:roles` as an object; OIDC clients expect a
// `groups` string array. An Action's name must equal its function's name.
const groupsClaimScript = `function groupsClaim(ctx, api) {
  if (ctx.v1.user.grants == undefined || ctx.v1.user.grants.count == 0) {
    return;
  }
  let groups = [];
  ctx.v1.user.grants.grants.forEach(grant => {
    grant.roles.forEach(role => groups.push(role));
  });
  api.v1.claims.setClaim('groups', groups);
}`

func configureSSO(ctx *pulumi.Context, cfg ssoInputs) (*ssoOutputs, error) {
	provider, err := zitadel.NewProvider(ctx, "zitadel", &zitadel.ProviderArgs{
		Domain:         pulumi.String(cfg.zitadelDomain),
		JwtProfileJson: cfg.zitadelJwtProfileJSON,
	})
	if err != nil {
		return nil, err
	}

	project, err := zitadel.NewProject(ctx, "homelab-project", &zitadel.ProjectArgs{
		OrgId:                pulumi.String(cfg.orgID),
		Name:                 pulumi.String("homelab"),
		ProjectRoleAssertion: pulumi.Bool(true),
		ProjectRoleCheck:     pulumi.Bool(false),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	for key, name := range map[string]string{roleAdmins: "Platform Administrators", roleDevelopers: "Developers"} {
		if _, err := zitadel.NewProjectRole(ctx, key+"-role", &zitadel.ProjectRoleArgs{
			OrgId:       pulumi.String(cfg.orgID),
			ProjectId:   project.ID(),
			RoleKey:     pulumi.String(key),
			DisplayName: pulumi.String(name),
		}, pulumi.Provider(provider)); err != nil {
			return nil, err
		}
	}

	groupsAction, err := zitadel.NewAction(ctx, "groups-claim", &zitadel.ActionArgs{
		OrgId:         pulumi.String(cfg.orgID),
		Name:          pulumi.String("groupsClaim"),
		Script:        pulumi.String(groupsClaimScript),
		Timeout:       pulumi.String("10s"),
		AllowedToFail: pulumi.Bool(true),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}
	for _, trigger := range []string{"TRIGGER_TYPE_PRE_USERINFO_CREATION", "TRIGGER_TYPE_PRE_ACCESS_TOKEN_CREATION"} {
		if _, err := zitadel.NewTriggerActions(ctx, "groups-claim-"+strings.ToLower(strings.TrimPrefix(trigger, "TRIGGER_TYPE_")), &zitadel.TriggerActionsArgs{
			OrgId:       pulumi.String(cfg.orgID),
			FlowType:    pulumi.String("FLOW_TYPE_CUSTOMISE_TOKEN"),
			TriggerType: pulumi.String(trigger),
			ActionIds:   pulumi.StringArray{groupsAction.ID()},
		}, pulumi.Provider(provider)); err != nil {
			return nil, err
		}
	}

	confidentialOIDC := func(key string, redirectURIs []string, idField, secretField string) (*zitadel.ApplicationOidc, error) {
		app, err := zitadel.NewApplicationOidc(ctx, "oidc-"+key, &zitadel.ApplicationOidcArgs{
			OrgId:                    pulumi.String(cfg.orgID),
			ProjectId:                project.ID(),
			Name:                     pulumi.String(key),
			RedirectUris:             pulumi.ToStringArray(redirectURIs),
			ResponseTypes:            pulumi.ToStringArray([]string{"OIDC_RESPONSE_TYPE_CODE"}),
			GrantTypes:               pulumi.ToStringArray([]string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"}),
			AppType:                  pulumi.String("OIDC_APP_TYPE_WEB"),
			AuthMethodType:           pulumi.String("OIDC_AUTH_METHOD_TYPE_BASIC"),
			AccessTokenRoleAssertion: pulumi.Bool(true),
			IdTokenRoleAssertion:     pulumi.Bool(true),
			IdTokenUserinfoAssertion: pulumi.Bool(true),
		}, pulumi.Provider(provider))
		if err != nil {
			return nil, err
		}

		payload := pulumi.All(app.ClientId, app.ClientSecret).ApplyT(func(vals []any) (string, error) {
			b, err := json.Marshal(map[string]string{
				idField:     vals[0].(string),
				secretField: vals[1].(string),
			})
			return string(b), err
		}).(pulumi.StringOutput)

		if _, err := kv.NewSecretV2(ctx, "bao-sso-"+key, &kv.SecretV2Args{
			Mount:    cfg.kvMountPath,
			Name:     pulumi.String("sso/" + key),
			DataJson: pulumi.ToSecret(payload).(pulumi.StringOutput),
		}, pulumi.Provider(cfg.openbaoProvider)); err != nil {
			return nil, err
		}

		return app, nil
	}

	if _, err := confidentialOIDC(
		"argocd",
		[]string{fmt.Sprintf("https://argocd.%s/auth/callback", cfg.internalDomain)},
		"clientId", "clientSecret",
	); err != nil {
		return nil, err
	}

	if _, err := confidentialOIDC(
		"grafana",
		[]string{fmt.Sprintf("https://grafana.%s/login/generic_oauth", cfg.internalDomain)},
		"GF_AUTH_GENERIC_OAUTH_CLIENT_ID", "GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET",
	); err != nil {
		return nil, err
	}

	if _, err := confidentialOIDC(
		"backstage",
		[]string{fmt.Sprintf("https://backstage.%s/api/auth/oidc/handler/frame", cfg.internalDomain)},
		"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET",
	); err != nil {
		return nil, err
	}

	artifactKeeperOIDC, err := confidentialOIDC(
		"artifact-keeper",
		[]string{fmt.Sprintf("https://artifacts.%s/api/v1/auth/oidc/callback", cfg.internalDomain)},
		"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET",
	)
	if err != nil {
		return nil, err
	}

	openbaoRedirects := []string{
		fmt.Sprintf("https://bao.%s/ui/vault/auth/oidc/oidc/callback", cfg.internalDomain),
		"http://localhost:8250/oidc/callback",
	}
	openbaoOIDC, err := confidentialOIDC("openbao", openbaoRedirects, "clientId", "clientSecret")
	if err != nil {
		return nil, err
	}

	// OpenBao human login via Zitadel OIDC, trusting the internal PKI root CA.
	baoOidcAuth, err := jwt.NewAuthBackend(ctx, "openbao-oidc-auth", &jwt.AuthBackendArgs{
		Path:               pulumi.String("oidc"),
		Type:               pulumi.String("oidc"),
		OidcDiscoveryUrl:   pulumi.String("https://" + cfg.zitadelDomain),
		OidcDiscoveryCaPem: cfg.rootCaCert,
		OidcClientId:       openbaoOIDC.ClientId,
		OidcClientSecret:   openbaoOIDC.ClientSecret,
		DefaultRole:        pulumi.String("admin"),
	}, pulumi.Provider(cfg.openbaoProvider))
	if err != nil {
		return nil, err
	}

	if _, err := jwt.NewAuthBackendRole(ctx, "openbao-oidc-admin", &jwt.AuthBackendRoleArgs{
		Backend:             baoOidcAuth.Path,
		RoleName:            pulumi.String("admin"),
		UserClaim:           pulumi.String("email"),
		OidcScopes:          pulumi.ToStringArray([]string{"openid", "profile", "email"}),
		AllowedRedirectUris: pulumi.ToStringArray(openbaoRedirects),
		TokenPolicies:       pulumi.ToStringArray([]string{"default"}),
	}, pulumi.Provider(cfg.openbaoProvider)); err != nil {
		return nil, err
	}

	// Kargo uses public OIDC + PKCE (no client secret).
	kargoOIDC, err := zitadel.NewApplicationOidc(ctx, "oidc-kargo", &zitadel.ApplicationOidcArgs{
		OrgId:     pulumi.String(cfg.orgID),
		ProjectId: project.ID(),
		Name:      pulumi.String("kargo"),
		RedirectUris: pulumi.ToStringArray([]string{
			fmt.Sprintf("https://kargo.%s/login", cfg.internalDomain),
			"http://localhost:8080/callback",
		}),
		ResponseTypes:            pulumi.ToStringArray([]string{"OIDC_RESPONSE_TYPE_CODE"}),
		GrantTypes:               pulumi.ToStringArray([]string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"}),
		AppType:                  pulumi.String("OIDC_APP_TYPE_USER_AGENT"),
		AuthMethodType:           pulumi.String("OIDC_AUTH_METHOD_TYPE_NONE"),
		IdTokenRoleAssertion:     pulumi.Bool(true),
		IdTokenUserinfoAssertion: pulumi.Bool(true),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	// SAML v2 applications for services that require SAML instead of OIDC.
	for _, saml := range cfg.samlApps {
		metadata := fmt.Sprintf(
			`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID=%q><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=%q index="0"/></md:SPSSODescriptor></md:EntityDescriptor>`,
			saml.EntityID, saml.AcsURL,
		)
		if _, err := zitadel.NewApplicationSaml(ctx, "saml-"+saml.Name, &zitadel.ApplicationSamlArgs{
			OrgId:       pulumi.String(cfg.orgID),
			ProjectId:   project.ID(),
			Name:        pulumi.String(saml.Name),
			MetadataXml: pulumi.String(metadata),
		}, pulumi.Provider(provider)); err != nil {
			return nil, err
		}
	}

	return &ssoOutputs{
		kargoClientID:              kargoOIDC.ClientId,
		artifactKeeperClientID:     artifactKeeperOIDC.ClientId,
		artifactKeeperClientSecret: artifactKeeperOIDC.ClientSecret,
	}, nil
}
