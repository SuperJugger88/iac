import * as pulumi from "@pulumi/pulumi";
import * as vault from "@pulumi/vault";

export interface OpenBaoInputs {
  address: string;
  token: pulumi.Input<string>;
  kubernetesHost: string;
  kubernetesCaCert: pulumi.Input<string>;
  internalDomain: string;
}

export function configureOpenBao(cfg: OpenBaoInputs) {
  const provider = new vault.Provider("openbao", {
    address: cfg.address,
    token: cfg.token,
  });

  const kv = new vault.Mount(
    "secret-kv",
    {
      path: "secret",
      type: "kv",
      options: { version: "2" },
    },
    { provider },
  );

  const esoPolicy = new vault.Policy(
    "external-secrets-read",
    {
      name: "external-secrets",
      policy: `path "secret/data/*" { capabilities = ["read"] }
path "secret/metadata/*" { capabilities = ["read", "list"] }`,
    },
    { provider },
  );

  const pki = new vault.Mount(
    "internal-pki",
    {
      path: "pki",
      type: "pki",
      defaultLeaseTtlSeconds: 86400 * 30,
      maxLeaseTtlSeconds: 86400 * 3650,
    },
    { provider },
  );

  const rootCert = new vault.pkisecret.SecretBackendRootCert(
    "internal-root-ca",
    {
      backend: pki.path,
      type: "internal",
      commonName: `${cfg.internalDomain} Root CA`,
      ttl: "315360000",
    },
    { provider },
  );

  new vault.pkisecret.SecretBackendRole(
    "homelab-internal-pki-role",
    {
      backend: pki.path,
      name: "homelab-internal",
      allowedDomains: [cfg.internalDomain, "svc.cluster.local"],
      allowSubdomains: true,
      maxTtl: "7776000",
    },
    { provider, dependsOn: [rootCert] },
  );

  const certManagerPolicy = new vault.Policy(
    "cert-manager-pki",
    {
      name: "cert-manager",
      policy: `path "pki/sign/homelab-internal" { capabilities = ["create", "update"] }`,
    },
    { provider },
  );

  const k8sAuth = new vault.AuthBackend(
    "kubernetes-auth",
    {
      type: "kubernetes",
      path: "kubernetes",
    },
    { provider },
  );

  new vault.kubernetes.AuthBackendConfig(
    "kubernetes-auth-config",
    {
      backend: k8sAuth.path,
      kubernetesHost: cfg.kubernetesHost,
      kubernetesCaCert: cfg.kubernetesCaCert,
    },
    { provider },
  );

  new vault.kubernetes.AuthBackendRole(
    "eso-k8s-role",
    {
      backend: k8sAuth.path,
      roleName: "external-secrets",
      boundServiceAccountNames: ["external-secrets"],
      boundServiceAccountNamespaces: ["external-secrets"],
      tokenPolicies: [esoPolicy.name],
      tokenTtl: 3600,
    },
    { provider },
  );

  new vault.kubernetes.AuthBackendRole(
    "cert-manager-k8s-role",
    {
      backend: k8sAuth.path,
      roleName: "cert-manager",
      boundServiceAccountNames: ["cert-manager"],
      boundServiceAccountNamespaces: ["cert-manager"],
      tokenPolicies: [certManagerPolicy.name],
      tokenTtl: 3600,
    },
    { provider },
  );

  return { provider, kvPath: kv.path, rootCaCert: rootCert.certificate };
}
