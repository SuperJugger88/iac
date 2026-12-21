// Package storage declares RustFS users through its bridged Terraform provider: one per S3 writer, limited
// to its own bucket, plus Crossplane (bucket configuration only). Each user's keys land in OpenBao
// `storage/<user>`; the root keys reach only RustFS and this component.
package storage

import (
	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-terraform-provider/sdks/go/rustfs/rustfs"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/openbao"
)

type Args struct {
	// RustFS S3 endpoint as host:port, served over TLS by the Cilium Gateway with the internal CA.
	Endpoint string
	OpenBao  *openbao.OpenBao
}

type Storage struct {
	pulumi.ResourceState
}

// Writer → bucket. Buckets themselves are Crossplane `Bucket`s in gitops/storage.
var bucketUsers = map[string]string{
	"velero":           "velero",
	"cnpg":             "cnpg-backups",
	"openbao-snapshot": "openbao-snapshots",
	"artifact-keeper":  "artifact-keeper",
	// Backups of the GitLab host (provision role `gitlab`), read there through the Salt pillar.
	"gitlab": "gitlab-backups",
}

var allBuckets = pulumi.StringArray{pulumi.String("arn:aws:s3:::*")}

// Crossplane creates and configures team buckets but never reads, writes or deletes their data,
// and never deletes a bucket (RustFS accepts no wildcards inside action names).
var crossplaneStatements = rustfs.PolicyStatementArray{
	rustfs.PolicyStatementArgs{Effect: pulumi.String("Allow"), Actions: pulumi.StringArray{pulumi.String("s3:*")}, Resources: allBuckets},
	rustfs.PolicyStatementArgs{
		Effect:    pulumi.String("Deny"),
		Actions:   pulumi.ToStringArray([]string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket"}),
		Resources: allBuckets,
	},
}

func bucketStatements(bucket string) rustfs.PolicyStatementArray {
	return rustfs.PolicyStatementArray{rustfs.PolicyStatementArgs{
		Effect:    pulumi.String("Allow"),
		Actions:   pulumi.StringArray{pulumi.String("s3:*")},
		Resources: pulumi.ToStringArray([]string{"arn:aws:s3:::" + bucket, "arn:aws:s3:::" + bucket + "/*"}),
	}}
}

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*Storage, error) {
	s := &Storage{}
	if err := ctx.RegisterComponentResource("homelab:index:Storage", name, s, opts...); err != nil {
		return nil, err
	}
	parent := pulumi.Parent(s)
	provider, err := rustfs.NewProvider(ctx, "rustfs", &rustfs.ProviderArgs{
		Endpoint:  pulumi.String(args.Endpoint),
		Ssl:       pulumi.Bool(true),
		AccessKey: args.OpenBao.RustFSAccessKey,
		SecretKey: args.OpenBao.RustFSSecretKey,
	}, parent)
	if err != nil {
		return nil, err
	}
	in := []pulumi.ResourceOption{parent, pulumi.Provider(provider)}

	statements := map[string]rustfs.PolicyStatementArray{"crossplane": crossplaneStatements}
	for user, bucket := range bucketUsers {
		statements[user] = bucketStatements(bucket)
	}
	for user, document := range statements {
		secret, err := random.NewRandomPassword(ctx, "rustfs-"+user, &random.RandomPasswordArgs{Length: pulumi.Int(40), Special: pulumi.Bool(false)}, parent)
		if err != nil {
			return nil, err
		}
		u, err := rustfs.NewUser(ctx, user, &rustfs.UserArgs{AccessKey: pulumi.String(user), SecretKey: secret.Result}, in...)
		if err != nil {
			return nil, err
		}
		p, err := rustfs.NewPolicy(ctx, user, &rustfs.PolicyArgs{Name: pulumi.String(user), Statements: document}, in...)
		if err != nil {
			return nil, err
		}
		if _, err := rustfs.NewUserPolicyAttachment(ctx, user, &rustfs.UserPolicyAttachmentArgs{
			User:   pulumi.String(user),
			Policy: pulumi.String(user),
		}, append(in, pulumi.DependsOn([]pulumi.Resource{u, p}))...); err != nil {
			return nil, err
		}
		if err := args.OpenBao.WriteKV(ctx, "storage-"+user, "storage/"+user,
			pulumi.StringMap{"RUSTFS_ACCESS_KEY": pulumi.String(user), "RUSTFS_SECRET_KEY": secret.Result}, parent); err != nil {
			return nil, err
		}
	}
	return s, ctx.RegisterResourceOutputs(s, pulumi.Map{})
}
