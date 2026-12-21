package main

import (
	"encoding/json"

	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-terraform-provider/sdks/go/minio/v3/minio"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type objectStorageInputs struct {
	// RustFS S3 endpoint as host:port, served over TLS by the Cilium Gateway with the internal CA.
	endpoint        string
	openbaoProvider *vault.Provider
	kvMountPath     pulumi.StringOutput
}

// One RustFS user per writer, each limited to its own bucket. The root keys in `storage/rustfs` stay with
// RustFS itself and this stage; every user's keys land in `storage/<user>` for its ExternalSecret.
var bucketUsers = map[string]string{
	"velero":           "velero",
	"cnpg":             "cnpg-backups",
	"openbao-snapshot": "openbao-snapshots",
	"artifact-keeper":  "artifact-keeper",
}

// Crossplane creates and configures team buckets but never reads, writes or deletes their data,
// and never deletes a bucket (RustFS accepts no wildcards inside action names).
const crossplanePolicy = `{"Version":"2012-10-17","Statement":[` +
	`{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]},` +
	`{"Effect":"Deny","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:DeleteBucket"],"Resource":["arn:aws:s3:::*"]}]}`

func bucketPolicy(bucket string) (string, error) {
	b, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Effect":   "Allow",
			"Action":   []string{"s3:*"},
			"Resource": []string{"arn:aws:s3:::" + bucket, "arn:aws:s3:::" + bucket + "/*"},
		}},
	})
	return string(b), err
}

func configureObjectStorage(ctx *pulumi.Context, cfg objectStorageInputs) error {
	baoOpts := pulumi.Provider(cfg.openbaoProvider)
	root := kv.LookupSecretV2Output(ctx, kv.LookupSecretV2OutputArgs{
		Mount: cfg.kvMountPath,
		Name:  pulumi.String("storage/rustfs"),
	}, pulumi.Provider(cfg.openbaoProvider))
	rootKey := func(k string) pulumi.StringOutput {
		return pulumi.ToSecret(root.Data().MapIndex(pulumi.String(k))).(pulumi.StringOutput)
	}
	provider, err := minio.NewProvider(ctx, "rustfs", &minio.ProviderArgs{
		MinioServer:   pulumi.String(cfg.endpoint),
		MinioSsl:      pulumi.Bool(true),
		MinioUser:     rootKey("RUSTFS_ACCESS_KEY"),
		MinioPassword: rootKey("RUSTFS_SECRET_KEY"),
	})
	if err != nil {
		return err
	}
	opts := pulumi.Provider(provider)

	policies := map[string]string{"crossplane": crossplanePolicy}
	for user, bucket := range bucketUsers {
		if policies[user], err = bucketPolicy(bucket); err != nil {
			return err
		}
	}
	for user, document := range policies {
		secret, err := random.NewRandomPassword(ctx, "rustfs-"+user, &random.RandomPasswordArgs{Length: pulumi.Int(40), Special: pulumi.Bool(false)})
		if err != nil {
			return err
		}
		u, err := minio.NewIamUser(ctx, user, &minio.IamUserArgs{Name: pulumi.String(user), Secret: secret.Result}, opts)
		if err != nil {
			return err
		}
		p, err := minio.NewIamPolicy(ctx, user, &minio.IamPolicyArgs{Name: pulumi.String(user), Policy: pulumi.String(document)}, opts)
		if err != nil {
			return err
		}
		if _, err := minio.NewIamUserPolicyAttachment(ctx, user, &minio.IamUserPolicyAttachmentArgs{UserName: u.Name, PolicyName: p.Name}, opts); err != nil {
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
		}, baoOpts); err != nil {
			return err
		}
	}
	return nil
}
