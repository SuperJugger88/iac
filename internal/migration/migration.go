// Package migration adopts resources moved from the retired single-project stack `homelab-iac`
// (scripts/migrate-state.sh), where every resource was top-level, into the components that now parent them.
package migration

import (
	"context"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// AdoptTopLevel aliases every resource to its former top-level URN, so a moved resource changes parent
// in place instead of being replaced. Aliases resolve only when the old URN exists in the state.
//
// shortcut: needed until one `pulumi up` per stack has run after the move; delete it after that.
func AdoptTopLevel(ctx *pulumi.Context) error {
	return ctx.RegisterResourceTransform(func(_ context.Context, args *pulumi.ResourceTransformArgs) *pulumi.ResourceTransformResult {
		args.Opts.Aliases = append(args.Opts.Aliases, pulumi.Alias{NoParent: pulumi.Bool(true)})
		return &pulumi.ResourceTransformResult{Props: args.Props, Opts: args.Opts}
	})
}
