# iac

Foundation bootstrap and stateful API configuration with **Pulumi** (Go).

Kubernetes manifests cannot create a cluster before Kubernetes exists, nor call Zitadel's, OpenBao's,
Artifact Keeper's or GitLab's APIs without leaking the secrets those calls generate. Pulumi owns those two
boundaries and hands everything else to `gitops`.

```tree
- iac/
  - stacks/
    - cluster/    # Pulumi project homelab-cluster: Talos, Cilium, auto-unseal, Argo CD
    - platform/   # Pulumi project homelab-platform: OpenBao, Zitadel, Artifact Keeper, RustFS, GitLab
  - internal/     # one package and one component resource (homelab:index:<Name>) per domain
    - cluster/
    - openbao/
    - sso/
    - artifactkeeper/
    - storage/
    - gitlab/
    - mirrors/    # registry → Artifact Keeper remote, shared by Talos mirrors and the remotes
    - mocks/      # offline Pulumi mocks for unit tests
    - migration/  # aliases for resources moved out of the former single stack
  - policies/pulumi/  # CrossGuard policy pack (OPA/Rego) for preview and up
  - scripts/      # migrate-state.sh
  - sdks/         # generated SDKs of the bridged Terraform providers
```

Two stacks, because they change at different rates and with different blast radius: a platform change can
never touch a Talos node.

## Cluster stack (`stacks/cluster`, [`internal/cluster`](internal/cluster))

Talos Linux machine secrets, controlplane/worker configs (Cilium CNI-less, `vm.max_map_count=262144`, image
pulls through Artifact Keeper remotes `docker-remote`/`ghcr-remote`/`quay-remote`/`k8s-remote` with upstream
fallback, Talos API access for tuppr upgrades), etcd bootstrap, Cilium with the `loadBalancerCidr` IP pool,
OpenBao transit auto-unseal (`homelab-unseal` key on the seal OpenBao outside the cluster, an
encrypt/decrypt-only periodic token, its CA and the `seal` stanza in `openbao/openbao-seal`; the selectorless
Service `openbao/openbao-seal` maps the seal certificate's name onto `sealAddress`), Argo CD (ApplicationSet
progressive syncs), the root `homelab` `Application` pointing at `gitops/appsets` (owned only here), and the
Argo CD in-cluster Secret.

With `platformStack` set, it also applies the platform stack's outputs: the internal root CA into the nodes'
trusted roots, the image signing public key into ConfigMap `kyverno/homelab-cosign` (read by
`gitops/policies/verify-image-signatures.yaml`), and the label `homelab.internal/artifact-keeper=ready`,
which switches every platform chart to Artifact Keeper.

## Platform stack (`stacks/platform`)

- [`openbao`](internal/openbao): KV-v2, internal PKI CA (role `homelab-internal`), Kubernetes auth for
  ESO/cert-manager/Raft snapshots, the DNS TSIG key (`secret/dns/rfc2136`, shared by ExternalDNS and Knot),
  Salt access (master AppRole bound to `saltMasterCidrs`; minion token role `salt-minion` that may only sign
  certificates for `saltHostNames`, PKI role `salt-hosts`), the Cosign transit key `homelab-cosign`, and every credential the platform generates
  itself (database passwords and DSNs, Zitadel masterkey, Artifact Keeper JWT and Dependency-Track admin,
  Robusta signing key, RustFS root keys).
- [`sso`](internal/sso): Zitadel project, roles, the `groupsClaim` Action, OIDC clients (Argo CD, Grafana,
  Backstage, Artifact Keeper, OpenBao, GitLab, Kargo PKCE) and SAML v2 apps; client secrets go to `secret/sso/*`.
- [`artifactkeeper`](internal/artifactkeeper) (`enableArtifactKeeper`): through the bridged
  [Terraform provider](https://github.com/nicola-preda/terraform-provider-artifact-keeper): public read-only
  pull-through caches in project `mirrors` (container registries under the keys Talos mirrors use, Go, npm,
  PyPI, Cargo, Maven, NuGet, RubyGems, Hex, Composer, CRAN, conda-forge, Alpine, Debian, GitLab CE packages,
  Hugging Face, GitHub release and raw files), protected hosted repositories in project `platform` with one
  virtual URL per ecosystem, Zitadel SSO (`platform-admins` → administrators, `developers` → read/write on
  hosted repositories), GitLab CI OIDC (protected branches and tags of `gitlabGroup` → group `ci-publishers`),
  expiring tokens, and a Helm remote per HTTP chart repository of `gitops/appsets/platform.yaml`
  (`helmUpstreams`).
- [`storage`](internal/storage) (`enableObjectStorage`, once RustFS runs): one RustFS user per S3 writer limited
  to its bucket (`velero`, `cnpg`, `openbao-snapshot`, `artifact-keeper`, `gitlab`) and `crossplane` (bucket
  configuration only); keys go to `secret/storage/<user>`.
- [`gitlab`](internal/gitlab) (`enableGitLab`, once the `provision` host runs GitLab): group `gitlabGroup`, its
  Kubernetes runner (token in `secret/ci/gitlab-runner` for the `gitops` runner release), group CI/CD variables
  (`DAGGER_ENGINE`, Artifact Keeper package and Trivy proxies, `COSIGN_SIGNING_KEY`, `OPENBAO_ADDR`,
  `OPENBAO_JWT_ROLE`), and the OpenBao JWT role `ci-cosign`: only protected branches and tags of the group sign,
  through transit, so no signing key lives in CI. Per entry of `gitlabMirrors`, a project filled by gitops
  `git-mirror` (group access token in `secret/ci/git-mirror`), every branch and tag protected so only that token
  pushes, an optional Slack integration (`gitlabSlackWebhook`) for broken pipelines, and the group variable
  `GITHUB_STATUS_TOKEN` (`githubStatusToken`) that reports pipelines to GitHub. Project `iac` also gets the state
  store credentials, the seal address and role `pulumi-ci` (`pulumiCi`), and the schedule `iac-drift`.

## CI

GitHub-hosted runners keep running `ci-flow` on every pull request. The GitLab mirror runs [`.gitlab-ci.yml`](.gitlab-ci.yml)
inside the platform: `pulumi preview` of both stacks with the policy pack on every branch, and daily
`pulumi refresh --preview-only --expect-no-changes` (drift). Jobs read state through the state store keys and log in
to the seal OpenBao with their GitLab OIDC token (role `pulumi-ci`, cluster stack, `gitlabUrl` + `gitlabIacProject`:
protected refs only, transit `homelab-pulumi` encrypt/decrypt only). Since every mirrored branch is protected, anyone
who can push a branch to GitHub can run a preview with these credentials: keep GitHub write access to admins.

[`policies/pulumi`](policies/pulumi) (Rego, `pulumi-policy-opa`) denies unmasked secret-like CI variables, public
GitLab projects, CI tokens living longer than an hour and deletable transit keys; `opa test` runs in `dagger check`.

## Bootstrap

```sh
cd stacks/cluster && pulumi up     # 1. cluster; Argo CD then syncs gitops
cd stacks/platform && pulumi up    # 2. once OpenBao is initialised and Zitadel runs
cd stacks/cluster && pulumi config set platformStack organization/homelab-platform/homelab && pulumi up   # 3.
```

Repeat 2 and 3 whenever a platform output changes: after `enableArtifactKeeper` (remotes exist, charts switch
to them), and after rotating the signing key (`bao write -f transit/keys/homelab-cosign/rotate`).

## Configuration

Non-secret values are committed in each stack's `Pulumi.homelab.yaml`. Set the rest once:

- Cluster: `clusterEndpoint`, `controlPlaneIps`, `workerIps`, `loadBalancerCidr`, `sealAddress`
  (`https://<seal-host-ip>:8200`; an IP, since Knot DNS starts after OpenBao), `sealToken` (secret, an admin
  token of the seal OpenBao), `sealCaCertFile` (copy of the seal host's `/etc/openbao/tls/tls.crt`; copy it
  again whenever Salt reissues it), `platformStack` (step 3).
- Cluster, for CI: `gitlabUrl`, `gitlabIacProject` (committed) create the `pulumi-ci` JWT role on the seal.
- Platform, for CI (optional): `gitlabMirrors` (committed), `githubStatusToken` (secret, fine-grained GitHub token
  with commit statuses write), `gitlabSlackWebhook` (secret), `pulumiCi` (`backendUrl`,
  `stateCaCertFile`, `sealAddress`, `sealCaCertFile`) with secrets `pulumiStateAccessKey`/`pulumiStateSecretKey`.
- Platform: `openbaoToken`, `kubernetesCaCert`, `saltMasterCidrs`, `zitadelJwtProfileJson`, `zitadelOrgId`,
  `samlApps` (optional), `artifactKeeperToken` (an admin API token from the first admin login), `gitlabToken`
  (an admin personal access token, scope `api`). The providers verify TLS against the system trust store, so the
  host running `pulumi up` must trust the internal root CA (`rootCaCert` output).

Seed once in OpenBao KV `secret/` only what third parties issue: `ci/renovate` (Renovate token),
`observability/slack` (`SLACK_API_KEY`, the bot token Robusta posts with).

## State

Both stacks' state lives outside the cluster it builds, on the RustFS of a `provision` host with role `state`
(bucket `pulumi-state`, keys in that host's `/etc/rustfs/credentials`, self-signed certificate
`/etc/rustfs/tls/rustfs_cert.pem`); secrets inside it are encrypted by the transit key `homelab-pulumi` on the
seal OpenBao, which the cluster stack creates and protects.

```sh
export AWS_ACCESS_KEY_ID=pulumi AWS_SECRET_ACCESS_KEY=<from the state host> AWS_CA_BUNDLE=<copy of rustfs_cert.pem>
pulumi login 's3://pulumi-state?endpoint=https://<state-host>:9000&s3ForcePathStyle=true&region=us-east-1'
# First run only: no transit key exists yet, so start with a passphrase and switch once the seal stage ran.
(cd stacks/cluster && pulumi stack init homelab --secrets-provider passphrase)
export VAULT_ADDR=<sealAddress> VAULT_TOKEN=<seal admin token> VAULT_CACERT=<sealCaCertFile>
for s in cluster platform; do (cd stacks/$s && pulumi stack select -c homelab && pulumi stack change-secrets-provider hashivault://homelab-pulumi); done
```

### Migrating from the single stack `homelab-iac`

Run once, before the first `pulumi up` of either stack: `scripts/migrate-state.sh <source-stack>` moves every
resource whose type and name a stack's preview would create out of the old stack (`pulumi state move`) and lists
what stays behind. `internal/migration` aliases the moved resources to their new parents; drop it after one
`pulumi up` per stack.

## SDKs

`sdks/` holds the Go SDKs of the bridged Terraform providers in `stacks/platform/Pulumi.yaml` (`packages`).
Regenerate with `pulumi package add terraform-provider <provider> <version>` inside `stacks/platform`, move
the result to the repository's `sdks/`, then `go mod tidy` inside the SDK; never edit them by hand.

## Verify

```sh
mise install
mise run check          # seconds, local toolchain: go vet/test, golangci-lint, staticcheck, opa test, shellcheck
dagger check --env ci   # CI gate: go build/test -race, golangci-lint, staticcheck, Trivy, zizmor, opa test, and
                        # go test -tags=integration against an OpenBao dev server
```
