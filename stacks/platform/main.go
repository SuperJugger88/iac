// The platform stack: API configuration of services Argo CD runs (OpenBao, Zitadel, Artifact Keeper,
// RustFS) and of the off-cluster GitLab. Its outputs reach the cluster through the cluster stack.
package main

import (
	"os"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"

	"github.com/superjugger88/iac/internal/artifactkeeper"
	"github.com/superjugger88/iac/internal/gitlab"
	"github.com/superjugger88/iac/internal/migration"
	"github.com/superjugger88/iac/internal/openbao"
	"github.com/superjugger88/iac/internal/sso"
	"github.com/superjugger88/iac/internal/storage"
)

func main() {
	pulumi.Run(func(ctx *pulumi.Context) error {
		if err := migration.AdoptTopLevel(ctx); err != nil {
			return err
		}
		cfg := config.New(ctx, "")
		domain := cfg.Require("internalDomain")
		var saltMasterCIDRs, saltHostNames []string
		cfg.RequireObject("saltMasterCidrs", &saltMasterCIDRs)
		if err := cfg.GetObject("saltHostNames", &saltHostNames); err != nil {
			return err
		}

		bao, err := openbao.New(ctx, "openbao", openbao.Args{
			Address:          cfg.Require("openbaoAddress"),
			Token:            cfg.RequireSecret("openbaoToken"),
			KubernetesHost:   cfg.Require("kubernetesHost"),
			KubernetesCACert: cfg.RequireSecret("kubernetesCaCert"),
			InternalDomain:   domain,
			SaltMasterCIDRs:  saltMasterCIDRs,
			SaltHostNames:    saltHostNames,
		})
		if err != nil {
			return err
		}
		ctx.Export("rootCaCert", bao.RootCACert)
		ctx.Export("cosignPublicKey", bao.CosignPublicKey)

		var samlApps []sso.SAMLApp
		if err := cfg.GetObject("samlApps", &samlApps); err != nil {
			return err
		}
		zitadelDomain := cfg.Require("zitadelDomain")
		identity, err := sso.New(ctx, "zitadel", sso.Args{
			Domain:         zitadelDomain,
			JWTProfileJSON: cfg.RequireSecret("zitadelJwtProfileJson"),
			OrgID:          cfg.Require("zitadelOrgId"),
			InternalDomain: domain,
			OpenBao:        bao,
			SAMLApps:       samlApps,
		})
		if err != nil {
			return err
		}
		ctx.Export("kargoClientId", identity.KargoClientID)

		akHost := cfg.Require("artifactKeeperHost")
		var ci *artifactkeeper.CI
		if cfg.GetBool("enableGitLab") {
			url, group := cfg.Require("gitlabUrl"), cfg.Require("gitlabGroup")
			args := gitlab.Args{
				URL:                    url,
				Token:                  cfg.RequireSecret("gitlabToken"),
				Group:                  group,
				DaggerEngine:           cfg.Require("daggerEngine"),
				ArtifactKeeperHost:     akHost,
				OpenBaoInternalAddress: cfg.Require("openbaoInternalAddress"),
				OpenBao:                bao,
			}
			if err := gitlabPipelines(cfg, &args); err != nil {
				return err
			}
			if _, err := gitlab.New(ctx, "gitlab", args); err != nil {
				return err
			}
			ci = &artifactkeeper.CI{Issuer: url, Group: group}
		}

		if cfg.GetBool("enableArtifactKeeper") {
			if _, err := artifactkeeper.New(ctx, "artifact-keeper", artifactkeeper.Args{
				Host:             akHost,
				Token:            cfg.RequireSecret("artifactKeeperToken"),
				ZitadelDomain:    zitadelDomain,
				OIDCClientID:     identity.ArtifactKeeperClientID,
				OIDCClientSecret: identity.ArtifactKeeperClientSecret,
				CI:               ci,
			}); err != nil {
				return err
			}
			// Remotes exist: the cluster stack labels the Argo CD destination so charts pull through them.
			ctx.Export("artifactKeeperReady", pulumi.Bool(true))
		}

		if cfg.GetBool("enableObjectStorage") {
			if _, err := storage.New(ctx, "rustfs", storage.Args{Endpoint: "s3." + domain + ":443", OpenBao: bao}); err != nil {
				return err
			}
		}
		return nil
	})
}

// gitlabPipelines reads the optional GitLab settings of the mirrored projects: GitHub status reports, Slack
// alerts and the `iac` Pulumi pipelines (`pulumiCi`, with the state keys of the provision `state` host).
func gitlabPipelines(cfg *config.Config, args *gitlab.Args) error {
	if err := cfg.GetObject("gitlabMirrors", &args.Mirrors); err != nil {
		return err
	}
	if token, err := cfg.TrySecret("githubStatusToken"); err == nil {
		args.GitHubStatusToken = token
	}
	if webhook, err := cfg.TrySecret("gitlabSlackWebhook"); err == nil {
		args.SlackWebhook = webhook
	}
	var p struct {
		BackendURL      string `json:"backendUrl"`
		StateCACertFile string `json:"stateCaCertFile"`
		SealAddress     string `json:"sealAddress"`
		SealCACertFile  string `json:"sealCaCertFile"`
	}
	if err := cfg.GetObject("pulumiCi", &p); err != nil || p.BackendURL == "" {
		return err
	}
	stateCA, err := os.ReadFile(p.StateCACertFile)
	if err != nil {
		return err
	}
	sealCA, err := os.ReadFile(p.SealCACertFile)
	if err != nil {
		return err
	}
	args.Pulumi = &gitlab.PulumiCI{
		BackendURL:      p.BackendURL,
		AccessKeyID:     cfg.RequireSecret("pulumiStateAccessKey"),
		SecretAccessKey: cfg.RequireSecret("pulumiStateSecretKey"),
		StateCACert:     string(stateCA),
		SealAddress:     p.SealAddress,
		SealCACert:      string(sealCA),
	}
	return nil
}
