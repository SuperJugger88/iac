package main

import (
	"fmt"
	"strings"

	"github.com/pulumi/pulumi-github/sdk/v6/go/github"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type githubInputs struct {
	owner              string
	repositories       []string
	daggerEngine       string
	artifactKeeperHost string
	// Cosign key pair secrets for offline image signing; nil leaves signing keyless.
	cosignKey      pulumi.StringInput
	cosignPassword pulumi.StringInput
}

func configureGitHubCI(ctx *pulumi.Context, cfg githubInputs) error {
	provider, err := github.NewProvider(ctx, "github", &github.ProviderArgs{
		Owner: pulumi.String(cfg.owner),
	})
	if err != nil {
		return err
	}

	type kvPair struct{ name, value string }
	vars := []kvPair{
		{name: "DAGGER_ENGINE", value: cfg.daggerEngine},
	}
	if cfg.artifactKeeperHost != "" {
		// Trivy pulls its DBs as OCI artifacts from ghcr.io, proxied by the same remote as images.
		ghcr := fmt.Sprintf("%s/%s/aquasecurity", cfg.artifactKeeperHost, registryRemotes["ghcr.io"])
		vars = append(vars,
			kvPair{name: "GOPROXY", value: fmt.Sprintf("https://%s/api/go/go-remote,direct", cfg.artifactKeeperHost)},
			kvPair{name: "NPM_CONFIG_REGISTRY", value: fmt.Sprintf("https://%s/api/npm/npm-remote/", cfg.artifactKeeperHost)},
			kvPair{name: "UV_DEFAULT_INDEX", value: fmt.Sprintf("https://%s/api/pypi/pypi-remote/simple", cfg.artifactKeeperHost)},
			kvPair{name: "TRIVY_DB_REPOSITORY", value: ghcr + "/trivy-db:2"},
			kvPair{name: "TRIVY_JAVA_DB_REPOSITORY", value: ghcr + "/trivy-java-db:1"},
			kvPair{name: "TRIVY_CHECKS_BUNDLE_REPOSITORY", value: ghcr + "/trivy-checks:2"},
		)
	}

	secrets := map[string]pulumi.StringInput{}
	if cfg.cosignKey != nil {
		secrets["COSIGN_KEY"] = cfg.cosignKey
		secrets["COSIGN_PASSWORD"] = cfg.cosignPassword
	}

	for _, repo := range cfg.repositories {
		for _, v := range vars {
			resName := fmt.Sprintf("%s-%s", repo, strings.ToLower(v.name))
			if _, err := github.NewActionsVariable(ctx, resName, &github.ActionsVariableArgs{
				Repository:   pulumi.String(repo),
				VariableName: pulumi.String(v.name),
				Value:        pulumi.String(v.value),
			}, pulumi.Provider(provider)); err != nil {
				return err
			}
		}
		for name, value := range secrets {
			if _, err := github.NewActionsSecret(ctx, fmt.Sprintf("%s-%s", repo, strings.ToLower(name)), &github.ActionsSecretArgs{
				Repository: pulumi.String(repo),
				SecretName: pulumi.String(name),
				Value:      value,
			}, pulumi.Provider(provider)); err != nil {
				return err
			}
		}
	}

	return nil
}
