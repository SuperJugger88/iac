import * as pulumi from "@pulumi/pulumi";
import { deployCluster } from "./src/cluster";
import { configureGitHubCi } from "./src/github";
import { configureOpenBao } from "./src/openbao";
import { configureSso, SamlClientSpec } from "./src/sso";

const config = new pulumi.Config();
const internalDomain = config.get("internalDomain") ?? "homelab.internal";

// 1. Talos cluster + Cilium + Argo CD bootstrap (`homelab-iac:enableCluster=true`).
export const cluster = config.getBoolean("enableCluster")
  ? deployCluster({
      clusterName: config.get("clusterName") ?? "homelab",
      clusterEndpoint: config.require("clusterEndpoint"),
      controlPlaneIps: config.requireObject<string[]>("controlPlaneIps"),
      workerIps: config.getObject<string[]>("workerIps") ?? [],
      gitopsRepoUrl: config.get("gitopsRepoUrl") ?? "https://github.com/superjugger88/gitops.git",
    })
  : undefined;

// 2. OpenBao + Zitadel OIDC/SAML SSO (`homelab-iac:enablePlatform=true`, after Argo CD brings them up).
export const platform = config.getBoolean("enablePlatform")
  ? (() => {
      const bao = configureOpenBao({
        address: config.require("openbaoAddress"),
        token: config.requireSecret("openbaoToken"),
        kubernetesHost: config.require("kubernetesHost"),
        kubernetesCaCert: config.requireSecret("kubernetesCaCert"),
        internalDomain,
      });

      const sso = configureSso({
        zitadelDomain: config.get("zitadelDomain") ?? `auth.${internalDomain}`,
        zitadelJwtProfileJson: config.requireSecret("zitadelJwtProfileJson"),
        orgId: config.require("zitadelOrgId"),
        internalDomain,
        openbaoProvider: bao.provider,
        kvMountPath: bao.kvPath,
        samlApps: config.getObject<SamlClientSpec[]>("samlApps"),
      });

      return { rootCaCert: bao.rootCaCert, kargoClientId: sso.kargoClientId };
    })()
  : undefined;

// 3. GitHub self-hosted CI & Artifact Keeper proxy variables (`homelab-iac:enableGitHub=true`).
if (config.getBoolean("enableGitHub")) {
  configureGitHubCi({
    owner: config.get("githubOwner") ?? "SuperJugger88",
    repositories: config.getObject<string[]>("githubRepositories") ?? ["ci-flow", "gitops", "iac", "provision"],
    daggerEngine: config.get("daggerEngine") ?? "tcp://dagger-engine.dagger.svc.cluster.local:1234",
    artifactKeeperHost: config.get("artifactKeeperHost") ?? `artifacts.${internalDomain}`,
  });
}
