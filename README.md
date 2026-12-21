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
   `openbao/openbao-seal` Secret), Argo CD (ApplicationSet progressive syncs), and the root `homelab` `Application`
   pointing at `gitops/appsets` — owned only here, never declared in `gitops`.
2. **Identity & Secrets (`enablePlatform=true`, [`openbao.go`](openbao.go), [`sso.go`](sso.go)):**
   OpenBao KV-v2, internal PKI CA, Kubernetes auth for ESO/cert-manager/Raft snapshots, the DNS TSIG key
   (`secret/dns/rfc2136`, shared by ExternalDNS and Knot in `provision`), the `salt-master` AppRole bound to
   `saltMasterCidrs`, and Zitadel OIDC + SAML v2 clients (Argo CD, Grafana, Backstage, Artifact Keeper, OpenBao,
   Kargo PKCE) written straight into OpenBao `secret/sso/*`. Configured before the cluster resources, so a run
   with both stages enabled adds the root CA to the Talos nodes' trusted roots.
3. **GitHub CI wiring (`enableGitHub=true`, [`github.go`](github.go)):** sets `DAGGER_ENGINE` (in-cluster
   Dagger for self-hosted ARC runners), Artifact Keeper proxy variables (packages, Trivy DBs and checks bundle
   through `ghcr-remote`) and, with `cosignPrivateKey`, the `COSIGN_KEY`/`COSIGN_PASSWORD` secrets for offline image
   signing across the homelab repositories.

## Manual inputs

Cluster stage: `sealAddress` (`https://<seal-host-ip>:8200`; an IP, since Knot DNS starts after OpenBao),
`sealToken` (secret, an admin token of the seal OpenBao), `sealCaCertFile` (copy of the seal host's
`/etc/openbao/tls/tls.crt`).

Offline signing: the homelab Cosign key pair (public half in `gitops/policies/verify-image-signatures.yaml`):

```sh
pulumi config set --secret cosignPrivateKey < cosign.key
pulumi config set --secret cosignPassword "$(cat cosign.password)"
```

Seed once in OpenBao KV `secret/`: `storage/rustfs` (`RUSTFS_ACCESS_KEY`, `RUSTFS_SECRET_KEY`),
`database/platform-pg`, `zitadel/bootstrap`, `ci/arc-github-app`, `ci/renovate`, `observability/robusta`,
`backstage/runtime`, `artifact-keeper/runtime`. Artifact Keeper needs the remote repositories named above.

## Verify

```sh
mise install
dagger check --env ci   # go build/test, golangci-lint, staticcheck, Trivy, zizmor
```
