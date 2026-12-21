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
2d. **Object storage (`enableObjectStorage=true`, [`storage.go`](storage.go), once RustFS runs):** through the
   bridged [MinIO provider](https://github.com/aminueza/terraform-provider-minio) (`sdks/minio`, RustFS speaks the
   MinIO admin API), one RustFS user per S3 writer limited to its bucket (`velero`, `cnpg`, `openbao-snapshot`,
   `artifact-keeper`) and `crossplane` (bucket configuration only, no object access or bucket deletion); each
   user's keys go to OpenBao `secret/storage/<user>`, so the root keys reach only RustFS.
3. **GitHub CI wiring (`enableGitHub=true`, [`github.go`](github.go)):** sets `DAGGER_ENGINE` (in-cluster
   Dagger for self-hosted ARC runners), Artifact Keeper proxy variables (packages, the `alpine-remote` apk mirror, Trivy DBs and checks bundle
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

Seed once in OpenBao KV `secret/`: `storage/rustfs` (`RUSTFS_ACCESS_KEY`, `RUSTFS_SECRET_KEY`: the RustFS root
keys, read by the object storage stage),
`database/platform-pg`, `zitadel/bootstrap`, `ci/arc-github-app`, `ci/renovate`, `observability/robusta`,
`backstage/runtime`, `artifact-keeper/runtime`.

Artifact Keeper stage: `artifactKeeperToken` (secret, an admin API token from the first admin login). The
provider verifies TLS against the system trust store, so the host running `pulumi up` must trust the internal
root CA (`rootCaCert` output).

## Verify

```sh
mise install
dagger check --env ci   # go build/test, golangci-lint, staticcheck, Trivy, zizmor
```
