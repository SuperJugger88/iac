# AGENTS.md

Foundation and stateful API configuration with **Pulumi** (Go), as two stacks over shared packages:

- `stacks/<stack>/main.go` only reads config and composes components; no resources are declared there.
- `internal/<domain>/` — one package and one component resource (`homelab:index:<Name>`) per domain. Every
  resource is a child of its component (`pulumi.Parent`). Cross-domain values travel through component fields
  (e.g. `*openbao.OpenBao`), never through package-level state.
- `stacks/cluster` must never depend on a running platform: platform outputs arrive only through the optional
  `platformStack` reference, read as plain values (`GetOutputDetails`) because they decide which resources exist.
- Do not deploy steady-state Kubernetes workloads here: once `homelab` exists, `gitops` ApplicationSets own them.
- Values that differ per environment live in `stacks/<stack>/Pulumi.homelab.yaml`, never as literals in Go.
- A new HTTP chart repository in `gitops/appsets/platform.yaml` needs its entry in `helmUpstreams`
  (`internal/artifactkeeper`); a new S3 writer its user in `internal/storage` and a Crossplane `Bucket` in gitops.
- `sdks/` is generated (`pulumi package add`); never edit it by hand.
- Never put signing keys into CI secrets: CI signs through OpenBao transit (`internal/gitlab`).
- Tests use `internal/mocks`; synthesize components offline, never call real providers.
- Verify before committing: `mise run check` (seconds); CI runs the full gate, `dagger check --env ci`
  (adds integration tests, `-race`, Trivy, zizmor).
