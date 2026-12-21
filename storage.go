package main

import (
	"encoding/json"

	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-terraform-provider/sdks/go/rustfs/rustfs"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type objectStorageInputs struct {
	// RustFS S3 endpoint as host:port, served over TLS by the Cilium Gateway with the internal CA.
	endpoint        string
	rootAccessKey   pulumi.StringOutput
	rootSecretKey   pulumi.StringOutput
	openbaoProvider *vault.Provider
	kvMountPath     pulumi.StringOutput
}

// One RustFS user per writer, each limited to its own bucket. The root keys (`storage/rustfs`) stay with
// RustFS itself and this stage; every user's keys land in `storage/<user>` for its ExternalSecret.
var bucketUsers = map[string]string{
	"velero":           "velero",
	"cnpg":             "cnpg-backups",
	"openbao-snapshot": "openbao-snapshots",
	"artifact-keeper":  "artifact-keeper",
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

func configureObjectStorage(ctx *pulumi.Context, cfg objectStorageInputs) error {
	provider, err := rustfs.NewProvider(ctx, "rustfs", &rustfs.ProviderArgs{
		Endpoint:  pulumi.String(cfg.endpoint),
		Ssl:       pulumi.Bool(true),
		AccessKey: cfg.rootAccessKey,
		SecretKey: cfg.rootSecretKey,
	})
	if err != nil {
		return err
	}
	opts := pulumi.Provider(provider)

	statements := map[string]rustfs.PolicyStatementArray{"crossplane": crossplaneStatements}
	for user, bucket := range bucketUsers {
		statements[user] = bucketStatements(bucket)
	}
	for user, document := range statements {
		secret, err := random.NewRandomPassword(ctx, "rustfs-"+user, &random.RandomPasswordArgs{Length: pulumi.Int(40), Special: pulumi.Bool(false)})
		if err != nil {
			return err
		}
		u, err := rustfs.NewUser(ctx, user, &rustfs.UserArgs{AccessKey: pulumi.String(user), SecretKey: secret.Result}, opts)
		if err != nil {
			return err
		}
		p, err := rustfs.NewPolicy(ctx, user, &rustfs.PolicyArgs{Name: pulumi.String(user), Statements: document}, opts)
		if err != nil {
			return err
		}
		if _, err := rustfs.NewUserPolicyAttachment(ctx, user, &rustfs.UserPolicyAttachmentArgs{
			User:   pulumi.String(user),
			Policy: pulumi.String(user),
		}, opts, pulumi.DependsOn([]pulumi.Resource{u, p})); err != nil {
			return err
		}
		payload := secret.Result.ApplyT(func(s string) (string, error) {
			b, err := json.Marshal(map[string]string{"RUSTFS_ACCESS_KEY": user, "RUSTFS_SECRET_KEY": s})
			return string(b), err
		}).(pulumi.StringOutput)
		if _, err := kv.NewSecretV2(ctx, "storage-"+user, &kv.SecretV2Args{
			Mount:    cfg.kvMountPath,
			Name:     pulumi.String("storage/" + user),
			DataJson: pulumi.ToSecret(payload).(pulumi.StringOutput),
		}, pulumi.Provider(cfg.openbaoProvider)); err != nil {
			return err
		}
	}
	return nil
}
