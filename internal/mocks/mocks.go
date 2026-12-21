// Package mocks runs Pulumi programs offline for unit tests: providers return their inputs plus the
// few outputs the components read back.
package mocks

import (
	"sync"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type Mocks struct {
	mu      sync.Mutex
	Created []string
}

func (m *Mocks) NewResource(args pulumi.MockResourceArgs) (string, resource.PropertyMap, error) {
	m.mu.Lock()
	m.Created = append(m.Created, args.TypeToken+":"+args.Name)
	m.mu.Unlock()

	id := args.Name + "-id"
	outs := args.Inputs.Copy()
	switch args.TypeToken {
	case "talos:machine/secrets:Secrets":
		outs["clientConfiguration"] = resource.NewObjectProperty(resource.PropertyMap{
			"caCertificate":     resource.NewStringProperty("test-ca"),
			"clientCertificate": resource.NewStringProperty("test-cert"),
			"clientKey":         resource.NewStringProperty("test-key"),
		})
		outs["machineSecrets"] = resource.NewObjectProperty(resource.PropertyMap{})
	case "talos:cluster/kubeconfig:Kubeconfig":
		outs["kubeconfigRaw"] = resource.NewStringProperty("apiVersion: v1\nkind: Config\n")
	case "vault:pkisecret/secretBackendRootCert:SecretBackendRootCert":
		outs["certificate"] = resource.NewStringProperty("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----")
	case "random:index/randomBytes:RandomBytes":
		outs["base64"] = resource.NewStringProperty("dGVzdA==")
	case "random:index/randomPassword:RandomPassword":
		outs["result"] = resource.NewStringProperty("pw-" + args.Name)
	case "vault:transit/secretBackendKey:SecretBackendKey":
		outs["keys"] = resource.NewArrayProperty([]resource.PropertyValue{
			resource.NewObjectProperty(resource.PropertyMap{"public_key": resource.NewStringProperty("-----BEGIN PUBLIC KEY-----\nv1\n-----END PUBLIC KEY-----")}),
		})
	case "vault:index/token:Token":
		outs["clientToken"] = resource.NewStringProperty("s.autounseal")
	case "zitadel:index/applicationOidc:ApplicationOidc":
		outs["clientId"] = resource.NewStringProperty("cid-" + args.Name)
		outs["clientSecret"] = resource.NewStringProperty("csec-" + args.Name)
	case "gitlab:index/group:Group":
		id = "42" // GitLab IDs are numeric
	case "gitlab:index/userRunner:UserRunner":
		outs["token"] = resource.NewStringProperty("glrt-test")
	}
	return id, outs, nil
}

func (m *Mocks) Call(args pulumi.MockCallArgs) (resource.PropertyMap, error) {
	if args.Token == "talos:machine/getConfiguration:getConfiguration" {
		return resource.PropertyMap{"machineConfiguration": resource.NewStringProperty("version: v1alpha1")}, nil
	}
	return resource.PropertyMap{}, nil
}

// Run synthesizes fn offline and returns the resources it registered.
func Run(t *testing.T, fn pulumi.RunFunc) ([]string, error) {
	t.Helper()
	m := &Mocks{}
	err := pulumi.RunErr(fn, pulumi.WithMocks("homelab", "test", m))
	return m.Created, err
}
