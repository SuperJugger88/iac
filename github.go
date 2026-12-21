package main

import (
	"fmt"
	"strings"

	"github.com/pulumi/pulumi-github/sdk/v6/go/github"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// runnerScaleSetName in gitops/values/arc-runners/values.yaml: every repository's scale set carries it.
const arcRunnerLabel = "homelab-dagger"

type githubInputs struct {
	owner              string
	repositories       []string
	daggerEngine       string
	// Runner label the jobs request (`runs-on`), the ARC scale set name in gitops.
	runnerLabel        string
	artifactKeeperHost string
	// OpenBao as seen from the in-cluster Dagger engine; CI signs images through its transit engine.
	openbaoAddress string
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
		{name: "DAGGER_RUNS_ON", value: fmt.Sprintf("%q", cfg.runnerLabel)},
		{name: "COSIGN_SIGNING_KEY", value: "hashivault://" + cosignKeyName},
		{name: "OPENBAO_ADDR", value: cfg.openbaoAddress},
		{name: "OPENBAO_JWT_ROLE", value: "ci-cosign"},
	}
	if cfg.artifactKeeperHost != "" {
		// Trivy pulls its DBs as OCI artifacts from ghcr.io, proxied by the same remote as images.
		ghcr := fmt.Sprintf("%s/%s/aquasecurity", cfg.artifactKeeperHost, registryRemotes["ghcr.io"])
		vars = append(vars,
			// No `direct` fallback: every module passes the proxy's scan gate, and CI stays air-gapped.
			kvPair{name: "GOPROXY", value: fmt.Sprintf("https://%s/go/go-remote", cfg.artifactKeeperHost)},
			kvPair{name: "NPM_CONFIG_REGISTRY", value: fmt.Sprintf("https://%s/npm/npm/", cfg.artifactKeeperHost)},
			kvPair{name: "UV_DEFAULT_INDEX", value: fmt.Sprintf("https://%s/pypi/pypi/simple", cfg.artifactKeeperHost)},
			kvPair{name: "ALPINE_MIRROR", value: fmt.Sprintf("https://%s/alpine/alpine-remote", cfg.artifactKeeperHost)},
			kvPair{name: "TRIVY_DB_REPOSITORY", value: ghcr + "/trivy-db:2"},
			kvPair{name: "TRIVY_JAVA_DB_REPOSITORY", value: ghcr + "/trivy-java-db:1"},
			kvPair{name: "TRIVY_CHECKS_BUNDLE_REPOSITORY", value: ghcr + "/trivy-checks:2"},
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
