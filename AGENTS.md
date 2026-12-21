# AGENTS.md

Foundation and stateful API configuration with **Pulumi** (Go):

- `cluster.go` — Talos Linux nodes, `kubeconfig`, Cilium + Argo CD + root `homelab` `Application` (`appsets/`).
  Do not deploy steady-state Kubernetes workloads here: once `homelab` exists, `gitops` ApplicationSets own them.
- `openbao.go` — OpenBao KV-v2, PKI internal CA, Kubernetes auth roles for External Secrets & cert-manager.
- `sso.go` — Zitadel project, OIDC & SAML v2 clients; writes generated client secrets straight into OpenBao KV.
- `github.go` — GitHub Actions variables (`DAGGER_ENGINE` and Artifact Keeper package proxies).
- Verify before committing: `dagger check --env ci` (runs `go`, `golangci-lint`, `staticcheck`, Trivy, zizmor).
