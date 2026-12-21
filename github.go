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
		vars = append(vars,
			kvPair{name: "GOPROXY", value: fmt.Sprintf("https://%s/api/go/go-remote,direct", cfg.artifactKeeperHost)},
			kvPair{name: "NPM_CONFIG_REGISTRY", value: fmt.Sprintf("https://%s/api/npm/npm-remote/", cfg.artifactKeeperHost)},
			kvPair{name: "UV_DEFAULT_INDEX", value: fmt.Sprintf("https://%s/api/pypi/pypi-remote/simple", cfg.artifactKeeperHost)},
			kvPair{name: "TRIVY_DB_REPOSITORY", value: fmt.Sprintf("%s/trivy-db", cfg.artifactKeeperHost)},
		)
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
	}

	return nil
}
