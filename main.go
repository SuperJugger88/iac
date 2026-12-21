package main

import (
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"
)

func main() {
	pulumi.Run(func(ctx *pulumi.Context) error {
		cfg := config.New(ctx, "")
		internalDomain := cfg.Get("internalDomain")
		if internalDomain == "" {
			internalDomain = "homelab.internal"
		}

		// 1. Talos cluster + Cilium + Argo CD bootstrap (`homelab-iac:enableCluster=true`).
		if cfg.GetBool("enableCluster") {
			clusterName := cfg.Get("clusterName")
			if clusterName == "" {
				clusterName = "homelab"
			}
			gitopsRepoURL := cfg.Get("gitopsRepoUrl")
			if gitopsRepoURL == "" {
				gitopsRepoURL = "https://github.com/superjugger88/gitops.git"
			}
			var cpIPs, workerIPs []string
			cfg.RequireObject("controlPlaneIps", &cpIPs)
			_ = cfg.TryObject("workerIps", &workerIPs)

			out, err := deployCluster(ctx, clusterInputs{
				clusterName:     clusterName,
				clusterEndpoint: cfg.Require("clusterEndpoint"),
				controlPlaneIPs: cpIPs,
				workerIPs:       workerIPs,
				gitopsRepoURL:   gitopsRepoURL,
			})
			if err != nil {
				return err
			}
			ctx.Export("kubeconfig", out.kubeconfig)
			ctx.Export("talosCaCert", out.talosCaCert)
		}

		// 2. OpenBao + Zitadel OIDC/SAML SSO (`homelab-iac:enablePlatform=true`, after Argo CD brings them up).
		if cfg.GetBool("enablePlatform") {
			bao, err := configureOpenBao(ctx, openBaoInputs{
				address:          cfg.Require("openbaoAddress"),
				token:            cfg.RequireSecret("openbaoToken"),
				kubernetesHost:   cfg.Require("kubernetesHost"),
				kubernetesCaCert: cfg.RequireSecret("kubernetesCaCert"),
				internalDomain:   internalDomain,
			})
			if err != nil {
				return err
			}

			zitadelDomain := cfg.Get("zitadelDomain")
			if zitadelDomain == "" {
				zitadelDomain = "auth." + internalDomain
			}
			var samlApps []samlClientSpec
			_ = cfg.TryObject("samlApps", &samlApps)

			sso, err := configureSSO(ctx, ssoInputs{
				zitadelDomain:         zitadelDomain,
				zitadelJwtProfileJSON: cfg.RequireSecret("zitadelJwtProfileJson"),
				orgID:                 cfg.Require("zitadelOrgId"),
				internalDomain:        internalDomain,
				openbaoProvider:       bao.provider,
				kvMountPath:           bao.kvPath,
				rootCaCert:            bao.rootCaCert,
				samlApps:              samlApps,
			})
			if err != nil {
				return err
			}
			ctx.Export("rootCaCert", bao.rootCaCert)
			ctx.Export("kargoClientId", sso.kargoClientID)
		}

		// 3. GitHub self-hosted CI & Artifact Keeper proxy variables (`homelab-iac:enableGitHub=true`).
		if cfg.GetBool("enableGitHub") {
			owner := cfg.Get("githubOwner")
			if owner == "" {
				owner = "SuperJugger88"
			}
			var repos []string
			if err := cfg.TryObject("githubRepositories", &repos); err != nil || len(repos) == 0 {
				repos = []string{"ci-flow", "gitops", "iac", "provision"}
			}
			daggerEngine := cfg.Get("daggerEngine")
			if daggerEngine == "" {
				daggerEngine = "tcp://dagger-engine.dagger.svc.cluster.local:1234"
			}
			artifactKeeperHost := cfg.Get("artifactKeeperHost")
			if artifactKeeperHost == "" {
				artifactKeeperHost = "artifacts." + internalDomain
			}
			if err := configureGitHubCI(ctx, githubInputs{
				owner:              owner,
				repositories:       repos,
				daggerEngine:       daggerEngine,
				artifactKeeperHost: artifactKeeperHost,
			}); err != nil {
				return err
			}
		}

		return nil
	})
}
