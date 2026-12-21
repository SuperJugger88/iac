import * as pulumi from "@pulumi/pulumi";
import * as vault from "@pulumi/vault";
import * as zitadel from "@pulumiverse/zitadel";

export interface SamlClientSpec {
  name: string;
  entityId: string;
  acsUrl: string;
}

export interface SsoInputs {
  zitadelDomain: string;
  zitadelJwtProfileJson: pulumi.Input<string>;
  orgId: pulumi.Input<string>;
  internalDomain: string;
  openbaoProvider: vault.Provider;
  kvMountPath: pulumi.Input<string>;
  samlApps?: SamlClientSpec[];
}

export function configureSso(cfg: SsoInputs) {
  const provider = new zitadel.Provider("zitadel", {
    domain: cfg.zitadelDomain,
    jwtProfileJson: cfg.zitadelJwtProfileJson,
  });

  const project = new zitadel.Project(
    "homelab-project",
    {
      orgId: cfg.orgId,
      name: "homelab",
      projectRoleAssertion: true,
      projectRoleCheck: false,
    },
    { provider },
  );

  new zitadel.ProjectRole(
    "platform-admins-role",
    {
      orgId: cfg.orgId,
      projectId: project.id,
      roleKey: "platform-admins",
      displayName: "Platform Administrators",
    },
    { provider },
  );

  const confidentialOidc = (
    key: string,
    redirectUris: string[],
    secretMapper: (clientId: pulumi.Output<string>, clientSecret: pulumi.Output<string>) => pulumi.Input<string>,
  ) => {
    const app = new zitadel.ApplicationOidc(
      `oidc-${key}`,
      {
        orgId: cfg.orgId,
        projectId: project.id,
        name: key,
        redirectUris,
        responseTypes: ["OIDC_RESPONSE_TYPE_CODE"],
        grantTypes: ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
        appType: "OIDC_APP_TYPE_WEB",
        authMethodType: "OIDC_AUTH_METHOD_TYPE_BASIC",
        accessTokenRoleAssertion: true,
        idTokenRoleAssertion: true,
        idTokenUserinfoAssertion: true,
      },
      { provider },
    );

    new vault.kv.SecretV2(
      `bao-sso-${key}`,
      {
        mount: cfg.kvMountPath,
        name: `sso/${key}`,
        dataJson: secretMapper(app.clientId, app.clientSecret),
      },
      { provider: cfg.openbaoProvider },
    );

    return app;
  };

  confidentialOidc(
    "argocd",
    [`https://argocd.${cfg.internalDomain}/auth/callback`],
    (id, secret) => pulumi.jsonStringify({ clientId: id, clientSecret: secret }),
  );

  confidentialOidc(
    "grafana",
    [`https://grafana.${cfg.internalDomain}/login/generic_oauth`],
    (id, secret) =>
      pulumi.jsonStringify({
        GF_AUTH_GENERIC_OAUTH_CLIENT_ID: id,
        GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET: secret,
      }),
  );

  confidentialOidc(
    "backstage",
    [`https://backstage.${cfg.internalDomain}/api/auth/oidc/handler/frame`],
    (id, secret) => pulumi.jsonStringify({ OIDC_CLIENT_ID: id, OIDC_CLIENT_SECRET: secret }),
  );

  confidentialOidc(
    "artifact-keeper",
    [`https://artifacts.${cfg.internalDomain}/api/v1/auth/oidc/callback`],
    (id, secret) => pulumi.jsonStringify({ OIDC_CLIENT_ID: id, OIDC_CLIENT_SECRET: secret }),
  );

  const openbaoOidc = confidentialOidc(
    "openbao",
    [
      `https://bao.${cfg.internalDomain}/ui/vault/auth/oidc/oidc/callback`,
      "http://localhost:8250/oidc/callback",
    ],
    (id, secret) => pulumi.jsonStringify({ clientId: id, clientSecret: secret }),
  );

  // OpenBao human login via Zitadel OIDC.
  const baoOidcAuth = new vault.jwt.AuthBackend(
    "openbao-oidc-auth",
    {
      path: "oidc",
      type: "oidc",
      oidcDiscoveryUrl: `https://${cfg.zitadelDomain}`,
      oidcClientId: openbaoOidc.clientId,
      oidcClientSecret: openbaoOidc.clientSecret,
      defaultRole: "admin",
    },
    { provider: cfg.openbaoProvider },
  );

  new vault.jwt.AuthBackendRole(
    "openbao-oidc-admin",
    {
      backend: baoOidcAuth.path,
      roleName: "admin",
      userClaim: "email",
      oidcScopes: ["openid", "profile", "email"],
      allowedRedirectUris: [
        `https://bao.${cfg.internalDomain}/ui/vault/auth/oidc/oidc/callback`,
        "http://localhost:8250/oidc/callback",
      ],
      tokenPolicies: ["default"],
    },
    { provider: cfg.openbaoProvider },
  );

  // Kargo uses public OIDC + PKCE (no client secret).
  const kargoOidc = new zitadel.ApplicationOidc(
    "oidc-kargo",
    {
      orgId: cfg.orgId,
      projectId: project.id,
      name: "kargo",
      redirectUris: [
        `https://kargo.${cfg.internalDomain}/login`,
        "http://localhost:8080/callback",
      ],
      responseTypes: ["OIDC_RESPONSE_TYPE_CODE"],
      grantTypes: ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
      appType: "OIDC_APP_TYPE_USER_AGENT",
      authMethodType: "OIDC_AUTH_METHOD_TYPE_NONE",
      idTokenRoleAssertion: true,
      idTokenUserinfoAssertion: true,
    },
    { provider },
  );

  // SAML v2 applications for services that require SAML instead of OIDC.
  for (const saml of cfg.samlApps ?? []) {
    new zitadel.ApplicationSaml(
      `saml-${saml.name}`,
      {
        orgId: cfg.orgId,
        projectId: project.id,
        name: saml.name,
        metadataXml: `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${saml.entityId}"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${saml.acsUrl}" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>`,
      },
      { provider },
    );
  }

  return { kargoClientId: kargoOidc.clientId };
}
