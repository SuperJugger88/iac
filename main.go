package main

import (
	"os"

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
		artifactKeeperHost := cfg.Get("artifactKeeperHost")
		if artifactKeeperHost == "" {
			artifactKeeperHost = "artifacts." + internalDomain
		}
		githubOwner := cfg.Get("githubOwner")
		if githubOwner == "" {
			githubOwner = "SuperJugger88"
		}

		// 2a. OpenBao auth/PKI/KV (`homelab-iac:enablePlatform=true`, after Argo CD brings it up).
		// Configured before the cluster so its root CA reaches the Talos nodes' trusted roots.
		var bao *openBaoOutputs
		var generated *platformSecrets
		if cfg.GetBool("enablePlatform") {
			var saltMasterCIDRs []string
			cfg.RequireObject("saltMasterCidrs", &saltMasterCIDRs)
			var err error
			bao, err = configureOpenBao(ctx, openBaoInputs{
				address:          cfg.Require("openbaoAddress"),
				token:            cfg.RequireSecret("openbaoToken"),
				kubernetesHost:   cfg.Require("kubernetesHost"),
				kubernetesCaCert: cfg.RequireSecret("kubernetesCaCert"),
				internalDomain:   internalDomain,
				saltMasterCIDRs:  saltMasterCIDRs,
				githubOwner:      githubOwner,
			})
			if err != nil {
				return err
			}
			ctx.Export("rootCaCert", bao.rootCaCert)
			ctx.Export("cosignPublicKey", bao.cosignPublicKey)
			if generated, err = seedPlatformSecrets(ctx, bao); err != nil {
				return err
			}
		}

		// 1. Talos cluster + Cilium + Argo CD bootstrap (`homelab-iac:enableCluster=true`).
		var cluster *clusterOutputs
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

			sealCaCertFile := cfg.Require("sealCaCertFile")
			sealCaCert, err := os.ReadFile(sealCaCertFile)
			if err != nil {
				return err
			}

			inputs := clusterInputs{
				clusterName:        clusterName,
				clusterEndpoint:    cfg.Require("clusterEndpoint"),
				controlPlaneIPs:    cpIPs,
				workerIPs:          workerIPs,
				gitopsRepoURL:      gitopsRepoURL,
				loadBalancerCIDR:   cfg.Require("loadBalancerCidr"),
				artifactKeeperHost: artifactKeeperHost,
				seal: sealInputs{
					address:    cfg.Require("sealAddress"),
					token:      cfg.RequireSecret("sealToken"),
					caCertFile: sealCaCertFile,
					caCert:     string(sealCaCert),
				},
			}
			if bao != nil {
				inputs.rootCaCert = bao.rootCaCert
				inputs.cosignPublicKey = bao.cosignPublicKey
			}
			if cluster, err = deployCluster(ctx, inputs); err != nil {
				return err
			}
			ctx.Export("kubeconfig", cluster.kubeconfig)
			ctx.Export("talosCaCert", cluster.talosCaCert)
		}

		var mirrors []pulumi.Resource

		// 2b. Zitadel OIDC/SAML SSO, client secrets written into OpenBao.
		if bao != nil {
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
			ctx.Export("kargoClientId", sso.kargoClientID)

			// 2c. Artifact Keeper repositories, SSO, groups and CI OIDC (`homelab-iac:enableArtifactKeeper=true`,
			// once Argo CD runs it).
			if cfg.GetBool("enableArtifactKeeper") {
				if mirrors, err = configureArtifactKeeper(ctx, artifactKeeperInputs{
					host:             artifactKeeperHost,
					token:            cfg.RequireSecret("artifactKeeperToken"),
					zitadelDomain:    zitadelDomain,
					oidcClientID:     sso.artifactKeeperClientID,
					oidcClientSecret: sso.artifactKeeperClientSecret,
					githubOwner:      githubOwner,
				}); err != nil {
					return err
				}
			}

			// 2d. RustFS user per backup writer and for Crossplane (`homelab-iac:enableObjectStorage=true`,
			// once RustFS runs); keys go to OpenBao `storage/<user>`.
			if cfg.GetBool("enableObjectStorage") {
				if err := configureObjectStorage(ctx, objectStorageInputs{
					endpoint:        "s3." + internalDomain + ":443",
					rootAccessKey:   generated.rustfsAccessKey,
					rootSecretKey:   generated.rustfsSecretKey,
					openbaoProvider: bao.provider,
					kvMountPath:     bao.kvPath,
				}); err != nil {
					return err
				}
			}
		}

		// Argo CD pulls Helm charts through Artifact Keeper once its remotes exist.
		if cluster != nil {
			if err := argoCDCluster(ctx, cluster, mirrors); err != nil {
				return err
			}
		}

		// 3. GitHub self-hosted CI & Artifact Keeper proxy variables (`homelab-iac:enableGitHub=true`).
		if cfg.GetBool("enableGitHub") {
			var repos []string
			if err := cfg.TryObject("githubRepositories", &repos); err != nil || len(repos) == 0 {
				repos = []string{"ci-flow", "gitops", "iac", "provision"}
			}
			daggerEngine := cfg.Get("daggerEngine")
			if daggerEngine == "" {
				daggerEngine = "tcp://dagger-engine.dagger.svc.cluster.local:1234"
			}
			if err := configureGitHubCI(ctx, githubInputs{
				owner:              githubOwner,
				repositories:       repos,
				daggerEngine:       daggerEngine,
				runnerLabel:        arcRunnerLabel,
				artifactKeeperHost: artifactKeeperHost,
				openbaoAddress:     "http://openbao.openbao.svc.cluster.local:8200",
			}); err != nil {
				return err
			}
		}

		return nil
	})
}
