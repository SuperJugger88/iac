// The cluster stack: everything that must exist before Argo CD can run, plus the in-cluster values the
// platform stack produces (read through `platformStack` once that stack has run).
package main

import (
	"os"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"

	"github.com/superjugger88/iac/internal/cluster"
	"github.com/superjugger88/iac/internal/migration"
)

func main() {
	pulumi.Run(func(ctx *pulumi.Context) error {
		if err := migration.AdoptTopLevel(ctx); err != nil {
			return err
		}
		cfg := config.New(ctx, "")
		var controlPlaneIPs, workerIPs []string
		cfg.RequireObject("controlPlaneIps", &controlPlaneIPs)
		if err := cfg.GetObject("workerIps", &workerIPs); err != nil {
			return err
		}
		sealCACertFile := cfg.Require("sealCaCertFile")
		sealCACert, err := os.ReadFile(sealCACertFile)
		if err != nil {
			return err
		}
		args := cluster.Args{
			Name:               cfg.Require("clusterName"),
			Endpoint:           cfg.Require("clusterEndpoint"),
			ControlPlaneIPs:    controlPlaneIPs,
			WorkerIPs:          workerIPs,
			GitopsRepoURL:      cfg.Require("gitopsRepoUrl"),
			LoadBalancerCIDR:   cfg.Require("loadBalancerCidr"),
			ArtifactKeeperHost: cfg.Require("artifactKeeperHost"),
			Seal: cluster.SealArgs{
				Address:    cfg.Require("sealAddress"),
				Token:      cfg.RequireSecret("sealToken"),
				CACertFile: sealCACertFile,
				CACert:     string(sealCACert),
				CIIssuer:   cfg.Get("gitlabUrl"),
				CIProject:  cfg.Get("gitlabIacProject"),
			},
		}
		if name := cfg.Get("platformStack"); name != "" {
			if err := readPlatform(ctx, name, &args); err != nil {
				return err
			}
		}

		c, err := cluster.New(ctx, "homelab", args)
		if err != nil {
			return err
		}
		ctx.Export("kubeconfig", c.Kubeconfig)
		ctx.Export("talosCaCert", c.TalosCACert)
		return nil
	})
}

// readPlatform takes the platform stack's outputs as plain values: they decide which resources exist,
// so they must be known while the program runs. A missing output keeps its zero value.
func readPlatform(ctx *pulumi.Context, name string, args *cluster.Args) error {
	ref, err := pulumi.NewStackReference(ctx, name, nil)
	if err != nil {
		return err
	}
	for key, dst := range map[string]any{
		"rootCaCert":          &args.RootCACert,
		"cosignPublicKey":     &args.CosignPublicKey,
		"artifactKeeperReady": &args.ArtifactKeeperReady,
	} {
		d, err := ref.GetOutputDetails(key)
		if err != nil {
			return err
		}
		switch p := dst.(type) {
		case *string:
			*p, _ = d.Value.(string)
		case *bool:
			*p, _ = d.Value.(bool)
		}
	}
	return nil
}
