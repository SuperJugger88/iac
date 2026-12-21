# iac

Foundation bootstrap and stateful API configuration with **Pulumi** (Go).

Kubernetes manifests cannot create a cluster before Kubernetes exists, nor can they call Zitadel's gRPC API
or OpenBao's auth/PKI APIs without leaking generated client secrets. Pulumi owns those two boundaries and
hands everything else to `gitops`:

1. **Cluster bootstrap (`enableCluster=true`, [`cluster.go`](cluster.go)):** Talos Linux machine secrets,
   controlplane/worker configs (Cilium CNI-less, `vm.max_map_count=262144`, image pulls through Artifact Keeper
   remotes `docker-remote`/`ghcr-remote`/`quay-remote`/`k8s-remote` with upstream fallback, Talos API access for
   tuppr upgrades, and the internal root CA once the platform stage exists), etcd bootstrap, initial Cilium with the
   `loadBalancerCidr` IP pool, OpenBao transit auto-unseal ([`seal.go`](seal.go): `homelab-unseal` key on the seal
   OpenBao outside the cluster, plus an encrypt/decrypt-only periodic token, its CA and the `seal` stanza in the
   `openbao/openbao-seal` Secret; the selectorless Service `openbao/openbao-seal` maps the name the seal certificate
   carries onto `sealAddress` for unsealing and metrics), Argo CD (ApplicationSet progressive syncs), and the root `homelab` `Application`
   pointing at `gitops/appsets` — owned only here, never declared in `gitops`.
2. **Identity & Secrets (`enablePlatform=true`, [`openbao.go`](openbao.go), [`sso.go`](sso.go)):**
   OpenBao KV-v2, internal PKI CA, Kubernetes auth for ESO/cert-manager/Raft snapshots, the DNS TSIG key
   (`secret/dns/rfc2136`, shared by ExternalDNS and Knot in `provision`), the Cosign transit key `homelab-cosign`
   with the `ci-cosign` JWT role for GitHub Actions OIDC (repository owner `githubOwner`, `main` and `v*` tags; sign
   only, the private key never leaves OpenBao), the `salt-master` AppRole bound to
   `saltMasterCidrs`, and Zitadel OIDC + SAML v2 clients (Argo CD, Grafana, Backstage, Artifact Keeper, OpenBao,
   Kargo PKCE) written straight into OpenBao `secret/sso/*`. Configured before the cluster resources, so a run
   with both stages enabled adds the root CA to the Talos nodes' trusted roots.
2c. **Artifact Keeper (`enableArtifactKeeper=true`, [`artifactkeeper.go`](artifactkeeper.go)):** through the
   [Terraform provider](https://github.com/nicola-preda/terraform-provider-artifact-keeper) bridged into `sdks/`
   (`pulumi package add terraform-provider registry.terraform.io/nicola-preda/artifact-keeper <version>`
   regenerates it): public read-only pull-through caches in project `mirrors` (container registries under the
   keys the Talos mirrors use, Go, npm, PyPI, Cargo, Maven, NuGet, RubyGems, Hex, Composer, CRAN, conda-forge,
   Alpine, Debian, Hugging Face), protected hosted repositories in project `platform` with one virtual URL per
   ecosystem (`npm`, `pypi`, `maven`, `cargo`: internal first, npm hosted names isolated), Zitadel SSO (role
   `platform-admins` → administrators, `developers` → read/write on hosted repositories, through the `groupsClaim`
   Action in `sso.go`), GitHub Actions OIDC (default branch and tags → group `ci-publishers`), expiring tokens,
   and a Helm remote per HTTP chart repository of `gitops/appsets/platform.yaml` (`helmUpstreams`; OCI charts
   use the image remotes, including `dagger-remote`). Once the remotes exist, the Argo CD in-cluster Secret
   ([`cluster.go`](cluster.go), label `homelab.internal/artifact-keeper=ready`) switches every platform chart to them.
2b. **Generated secrets (with the platform stage, [`secrets.go`](secrets.go)):** every credential nothing outside
   the cluster issues (database passwords and DSNs, Zitadel masterkey, Artifact Keeper JWT and Dependency-Track
   admin, Robusta signing key, RustFS root keys) is generated here and written to OpenBao KV for External Secrets.
2d. **Object storage (`enableObjectStorage=true`, [`storage.go`](storage.go), once RustFS runs):** through the
   bridged [RustFS provider](https://registry.terraform.io/providers/caberdo/rustfs) (`sdks/rustfs`), one
   RustFS user per S3 writer limited to its bucket (`velero`, `cnpg`, `openbao-snapshot`,
   `artifact-keeper`) and `crossplane` (bucket configuration only, no object access or bucket deletion); each
   user's keys go to OpenBao `secret/storage/<user>`, so the root keys reach only RustFS.
3. **GitHub CI wiring (`enableGitHub=true`, [`github.go`](github.go)):** sets `DAGGER_ENGINE` and `DAGGER_RUNS_ON`
   (the in-cluster Dagger engine, reached from the ARC scale sets `homelab-dagger` in `gitops`), Artifact Keeper proxy variables (packages, the `alpine-remote` apk mirror, Trivy DBs and checks bundle
   through `ghcr-remote`) and the OpenBao signing variables (`COSIGN_SIGNING_KEY`, `OPENBAO_ADDR`,
   `OPENBAO_JWT_ROLE`) across the homelab repositories: no signing secret lives in GitHub.

## Manual inputs

Cluster stage: `sealAddress` (`https://<seal-host-ip>:8200`; an IP, since Knot DNS starts after OpenBao),
`sealToken` (secret, an admin token of the seal OpenBao), `sealCaCertFile` (copy of the seal host's
`/etc/openbao/tls/tls.crt`; copy it again whenever Salt reissues that certificate).

Image signing: a run with both stages enabled writes the transit key's public half (`cosignPublicKey`) into
the ConfigMap `kyverno/homelab-cosign`, which `gitops/policies/verify-image-signatures.yaml` reads; until then
that policy admits no `ghcr.io/superjugger88/*` image. The key is protected: after rotating it
(`bao write -f transit/keys/homelab-cosign/rotate`), run `pulumi up` before the next release.

Seed once in OpenBao KV `secret/` only what third parties issue: `ci/arc-github-app` (GitHub App of the ARC
runners), `ci/renovate` (Renovate token), `observability/slack` (`SLACK_API_KEY`, the bot token Robusta posts with).

Artifact Keeper stage: `artifactKeeperToken` (secret, an admin API token from the first admin login). The
provider verifies TLS against the system trust store, so the host running `pulumi up` must trust the internal
root CA (`rootCaCert` output).

## State

The stack's state lives outside the cluster it builds, on the RustFS of a `provision` host with role `state`
(bucket `pulumi-state`, keys in that host's `/etc/rustfs/credentials`, self-signed certificate
`/etc/rustfs/tls/rustfs_cert.pem`); secrets inside it are encrypted by the transit key `homelab-pulumi` on the
seal OpenBao, which `seal.go` creates and protects.

```sh
export AWS_ACCESS_KEY_ID=pulumi AWS_SECRET_ACCESS_KEY=<from the state host> AWS_CA_BUNDLE=<copy of rustfs_cert.pem>
pulumi login 's3://pulumi-state?endpoint=https://<state-host>:9000&s3ForcePathStyle=true&region=us-east-1'
# First run only: no transit key exists yet, so start with a passphrase and switch once the seal stage ran.
pulumi stack init homelab --secrets-provider passphrase
export VAULT_ADDR=<sealAddress> VAULT_TOKEN=<seal admin token> VAULT_CACERT=<sealCaCertFile>
pulumi stack change-secrets-provider hashivault://homelab-pulumi
```

## Verify

```sh
mise install
dagger check --env ci   # go build/test, golangci-lint, staticcheck, Trivy, zizmor
```
