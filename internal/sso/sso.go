// Package sso declares Zitadel: the `homelab` project with its roles, the `groupsClaim` Action, and an OIDC
// or SAML client per platform service. Confidential client secrets go straight into OpenBao KV `sso/<app>`.
package sso

import (
	"fmt"
	"strings"

	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/jwt"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumiverse/pulumi-zitadel/sdk/go/zitadel"

	"github.com/superjugger88/iac/internal/openbao"
)

// Zitadel project roles, emitted as the flat `groups` claim that Artifact Keeper and Argo CD map to groups.
const (
	RoleAdmins     = "platform-admins"
	RoleDevelopers = "developers"
)

type SAMLApp struct {
	Name     string `json:"name"`
	EntityID string `json:"entityId"`
	AcsURL   string `json:"acsUrl"`
}

type Args struct {
	Domain         string
	JWTProfileJSON pulumi.StringInput
	OrgID          string
	InternalDomain string
	OpenBao        *openbao.OpenBao
	SAMLApps       []SAMLApp
}

type SSO struct {
	pulumi.ResourceState

	KargoClientID pulumi.StringOutput
	// Zitadel OIDC client of Artifact Keeper, which artifactkeeper registers there.
	ArtifactKeeperClientID     pulumi.StringOutput
	ArtifactKeeperClientSecret pulumi.StringOutput
}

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

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*SSO, error) {
	s := &SSO{}
	if err := ctx.RegisterComponentResource("homelab:index:SSO", name, s, opts...); err != nil {
		return nil, err
	}
	parent := pulumi.Parent(s)
	provider, err := zitadel.NewProvider(ctx, "zitadel", &zitadel.ProviderArgs{
		Domain:         pulumi.String(args.Domain),
		JwtProfileJson: args.JWTProfileJSON,
	}, parent)
	if err != nil {
		return nil, err
	}
	in := []pulumi.ResourceOption{parent, pulumi.Provider(provider)}
	bao := []pulumi.ResourceOption{parent, pulumi.Provider(args.OpenBao.Provider)}
	org := pulumi.String(args.OrgID)

	project, err := zitadel.NewProject(ctx, "homelab-project", &zitadel.ProjectArgs{
		OrgId:                org,
		Name:                 pulumi.String("homelab"),
		ProjectRoleAssertion: pulumi.Bool(true),
		ProjectRoleCheck:     pulumi.Bool(false),
	}, in...)
	if err != nil {
		return nil, err
	}
	for key, display := range map[string]string{RoleAdmins: "Platform Administrators", RoleDevelopers: "Developers"} {
		if _, err := zitadel.NewProjectRole(ctx, key+"-role", &zitadel.ProjectRoleArgs{
			OrgId:       org,
			ProjectId:   project.ID(),
			RoleKey:     pulumi.String(key),
			DisplayName: pulumi.String(display),
		}, in...); err != nil {
			return nil, err
		}
	}

	groupsAction, err := zitadel.NewAction(ctx, "groups-claim", &zitadel.ActionArgs{
		OrgId:         org,
		Name:          pulumi.String("groupsClaim"),
		Script:        pulumi.String(groupsClaimScript),
		Timeout:       pulumi.String("10s"),
		AllowedToFail: pulumi.Bool(true),
	}, in...)
	if err != nil {
		return nil, err
	}
	for _, trigger := range []string{"TRIGGER_TYPE_PRE_USERINFO_CREATION", "TRIGGER_TYPE_PRE_ACCESS_TOKEN_CREATION"} {
		if _, err := zitadel.NewTriggerActions(ctx, "groups-claim-"+strings.ToLower(strings.TrimPrefix(trigger, "TRIGGER_TYPE_")), &zitadel.TriggerActionsArgs{
			OrgId:       org,
			FlowType:    pulumi.String("FLOW_TYPE_CUSTOMISE_TOKEN"),
			TriggerType: pulumi.String(trigger),
			ActionIds:   pulumi.StringArray{groupsAction.ID()},
		}, in...); err != nil {
			return nil, err
		}
	}

	url := func(host, path string) string { return fmt.Sprintf("https://%s.%s%s", host, args.InternalDomain, path) }
	confidentialOIDC := func(key string, redirectURIs []string, idField, secretField string) (*zitadel.ApplicationOidc, error) {
		app, err := zitadel.NewApplicationOidc(ctx, "oidc-"+key, &zitadel.ApplicationOidcArgs{
			OrgId:                    org,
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
		}, in...)
		if err != nil {
			return nil, err
		}
		return app, args.OpenBao.WriteKV(ctx, "bao-sso-"+key, "sso/"+key,
			pulumi.StringMap{idField: app.ClientId, secretField: app.ClientSecret}, parent)
	}

	for _, c := range []struct{ key, host, path, idField, secretField string }{
		{"argocd", "argocd", "/auth/callback", "clientId", "clientSecret"},
		{"grafana", "grafana", "/login/generic_oauth", "GF_AUTH_GENERIC_OAUTH_CLIENT_ID", "GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET"},
		{"backstage", "backstage", "/api/auth/oidc/handler/frame", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"},
		// Read by the Salt pillar of the GitLab host (provision role `gitlab`).
		{"gitlab", "gitlab", "/users/auth/openid_connect/callback", "client_id", "client_secret"},
	} {
		if _, err := confidentialOIDC(c.key, []string{url(c.host, c.path)}, c.idField, c.secretField); err != nil {
			return nil, err
		}
	}
	artifactKeeperOIDC, err := confidentialOIDC("artifact-keeper", []string{url("artifacts", "/api/v1/auth/oidc/callback")}, "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET")
	if err != nil {
		return nil, err
	}

	openbaoRedirects := []string{url("bao", "/ui/vault/auth/oidc/oidc/callback"), "http://localhost:8250/oidc/callback"}
	openbaoOIDC, err := confidentialOIDC("openbao", openbaoRedirects, "clientId", "clientSecret")
	if err != nil {
		return nil, err
	}
	// OpenBao human login via Zitadel OIDC, trusting the internal PKI root CA.
	baoOidcAuth, err := jwt.NewAuthBackend(ctx, "openbao-oidc-auth", &jwt.AuthBackendArgs{
		Path:               pulumi.String("oidc"),
		Type:               pulumi.String("oidc"),
		OidcDiscoveryUrl:   pulumi.String("https://" + args.Domain),
		OidcDiscoveryCaPem: args.OpenBao.RootCACert,
		OidcClientId:       openbaoOIDC.ClientId,
		OidcClientSecret:   openbaoOIDC.ClientSecret,
		DefaultRole:        pulumi.String("admin"),
	}, bao...)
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
	}, bao...); err != nil {
		return nil, err
	}

	// Kargo uses public OIDC + PKCE (no client secret).
	kargoOIDC, err := zitadel.NewApplicationOidc(ctx, "oidc-kargo", &zitadel.ApplicationOidcArgs{
		OrgId:                    org,
		ProjectId:                project.ID(),
		Name:                     pulumi.String("kargo"),
		RedirectUris:             pulumi.ToStringArray([]string{url("kargo", "/login"), "http://localhost:8080/callback"}),
		ResponseTypes:            pulumi.ToStringArray([]string{"OIDC_RESPONSE_TYPE_CODE"}),
		GrantTypes:               pulumi.ToStringArray([]string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"}),
		AppType:                  pulumi.String("OIDC_APP_TYPE_USER_AGENT"),
		AuthMethodType:           pulumi.String("OIDC_AUTH_METHOD_TYPE_NONE"),
		IdTokenRoleAssertion:     pulumi.Bool(true),
		IdTokenUserinfoAssertion: pulumi.Bool(true),
	}, in...)
	if err != nil {
		return nil, err
	}

	// SAML v2 applications for services that require SAML instead of OIDC.
	for _, saml := range args.SAMLApps {
		metadata := fmt.Sprintf(
			`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID=%q><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location=%q index="0"/></md:SPSSODescriptor></md:EntityDescriptor>`,
			saml.EntityID, saml.AcsURL,
		)
		if _, err := zitadel.NewApplicationSaml(ctx, "saml-"+saml.Name, &zitadel.ApplicationSamlArgs{
			OrgId:       org,
			ProjectId:   project.ID(),
			Name:        pulumi.String(saml.Name),
			MetadataXml: pulumi.String(metadata),
		}, in...); err != nil {
			return nil, err
		}
	}

	s.KargoClientID = kargoOIDC.ClientId
	s.ArtifactKeeperClientID = artifactKeeperOIDC.ClientId
	s.ArtifactKeeperClientSecret = artifactKeeperOIDC.ClientSecret
	return s, ctx.RegisterResourceOutputs(s, pulumi.Map{"kargoClientId": s.KargoClientID})
}
