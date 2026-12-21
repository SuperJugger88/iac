import * as github from "@pulumi/github";

export interface GitHubInputs {
  owner: string;
  repositories: string[];
  daggerEngine: string;
  artifactKeeperHost?: string;
}

export function configureGitHubCi(cfg: GitHubInputs) {
  const provider = new github.Provider("github", { owner: cfg.owner });

  const vars: Record<string, string> = {
    DAGGER_ENGINE: cfg.daggerEngine,
  };

  if (cfg.artifactKeeperHost) {
    vars.GOPROXY = `https://${cfg.artifactKeeperHost}/api/go/go-remote,direct`;
    vars.NPM_CONFIG_REGISTRY = `https://${cfg.artifactKeeperHost}/api/npm/npm-remote/`;
    vars.UV_DEFAULT_INDEX = `https://${cfg.artifactKeeperHost}/api/pypi/pypi-remote/simple`;
    vars.TRIVY_DB_REPOSITORY = `${cfg.artifactKeeperHost}/trivy-db`;
  }

  for (const repo of cfg.repositories) {
    for (const [name, value] of Object.entries(vars)) {
      new github.ActionsVariable(
        `${repo}-${name.toLowerCase()}`,
        {
          repository: repo,
          variableName: name,
          value,
        },
        { provider },
      );
    }
  }
}
