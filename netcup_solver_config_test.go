package main

import (
	"strings"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

// These tests cover how the solver finds its secret: the secret lookup, the
// namespace rules, and the errors for a missing or malformed configuration.
// They use the client-go fake clientset, so they need no cluster.

// secretObject returns a secret with the given name and namespace.
func secretObject(name, namespace string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Data:       data,
	}
}

// restSecretData is a valid REST secret: an API key and nothing else.
func restSecretData() map[string][]byte {
	return map[string][]byte{"api-key": []byte(restKey)}
}

// solverWithObjects returns a solver whose cluster holds the given objects.
func solverWithObjects(objects ...runtime.Object) *netcupDNSProviderSolver {
	return &netcupDNSProviderSolver{client: fake.NewClientset(objects...)}
}

// challengeWithConfig builds a challenge whose solver config is the given JSON.
// An empty raw string means the challenge carries no solver config at all.
func challengeWithConfig(raw string, resourceNamespace string) *v1alpha1.ChallengeRequest {
	ch := &v1alpha1.ChallengeRequest{
		Action:            v1alpha1.ChallengeActionPresent,
		Type:              "dns-01",
		DNSName:           fakeZoneName,
		Key:               testKey,
		ResourceNamespace: resourceNamespace,
		ResolvedFQDN:      "_acme-challenge.host." + fakeZoneName + ".",
		ResolvedZone:      fakeZoneName + ".",
	}
	if raw != "" {
		ch.Config = &extapi.JSON{Raw: []byte(raw)}
	}
	return ch
}

func TestGetConfigReadsTheSecretInTheResourceNamespace(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "default", restSecretData()))
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`"}`, "default")

	cfg, err := solver.getConfig(ch)
	if err != nil {
		t.Fatalf("getConfig: %v", err)
	}
	if !cfg.useRestApi || cfg.apiKey != restKey {
		t.Errorf("getConfig read %+v, want the REST key from the secret", cfg)
	}
}

// secretNamespace in the Issuer config names the namespace of the secret, which
// may differ from the namespace of the Certificate.
func TestGetConfigHonoursSecretNamespace(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "cert-manager", restSecretData()))
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`","secretNamespace":"cert-manager"}`, "default")

	if _, err := solver.getConfig(ch); err != nil {
		t.Fatalf("getConfig with secretNamespace: %v", err)
	}
}

// Without secretNamespace, the secret is looked up next to the Certificate, so
// a secret that exists only in another namespace is not found.
func TestGetConfigDoesNotLookAcrossNamespacesByDefault(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "cert-manager", restSecretData()))
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`"}`, "default")

	_, err := solver.getConfig(ch)
	if err == nil {
		t.Fatal("expected an error: the secret is in another namespace")
	}
	if !strings.Contains(err.Error(), "unable to get secret 'default/"+fakeSecretName+"'") {
		t.Errorf("error %q should name the namespace it searched", err)
	}
}

func TestGetConfigNamesAMissingSecret(t *testing.T) {
	solver := solverWithObjects()
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`"}`, "default")

	_, err := solver.getConfig(ch)
	if err == nil {
		t.Fatal("expected an error for a missing secret")
	}
	if !strings.Contains(err.Error(), "unable to get secret 'default/"+fakeSecretName+"'") {
		t.Errorf("error %q should name the missing secret", err)
	}
}

func TestGetConfigNamesTheSecretWhoseDataIsInvalid(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "default", map[string][]byte{"customer-number": []byte("123456")}))
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`"}`, "default")

	_, err := solver.getConfig(ch)
	if err == nil {
		t.Fatal("expected an error for a secret without an API key")
	}
	if !strings.Contains(err.Error(), "secret 'default/"+fakeSecretName+"'") {
		t.Errorf("error %q should name the secret it came from", err)
	}
	if !strings.Contains(err.Error(), "api-key") {
		t.Errorf("error %q should name the missing api-key", err)
	}
}

func TestGetConfigRejectsAMissingSolverConfig(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "default", restSecretData()))

	if _, err := solver.getConfig(challengeWithConfig("", "default")); err == nil {
		t.Fatal("expected an error when the challenge has no solver config")
	}
}

func TestGetConfigRejectsMalformedSolverConfig(t *testing.T) {
	solver := solverWithObjects(secretObject(fakeSecretName, "default", restSecretData()))

	_, err := solver.getConfig(challengeWithConfig(`{"secretRef":`, "default"))
	if err == nil {
		t.Fatal("expected an error for malformed solver config")
	}
	if !strings.Contains(err.Error(), "error decoding solver config") {
		t.Errorf("error %q should say the solver config could not be decoded", err)
	}
}

// CleanUp reads the same secret as Present, so a missing secret must fail
// cleanup too, instead of silently leaving the challenge record behind.
func TestCleanUpFailsWhenTheSecretIsMissing(t *testing.T) {
	solver := solverWithObjects()
	ch := challengeWithConfig(`{"secretRef":"`+fakeSecretName+`"}`, "default")

	err := solver.CleanUp(ch)
	if err == nil {
		t.Fatal("CleanUp should fail when the secret is missing")
	}
	if !strings.Contains(err.Error(), "unable to get secret") {
		t.Errorf("error %q should say the secret could not be read", err)
	}
}

func TestNameIsNetcup(t *testing.T) {
	if got := (&netcupDNSProviderSolver{}).Name(); got != "netcup" {
		t.Errorf("Name() = %q, want %q", got, "netcup")
	}
}

func TestInitializeCreatesAKubernetesClient(t *testing.T) {
	solver := &netcupDNSProviderSolver{}

	if err := solver.Initialize(&rest.Config{Host: "https://127.0.0.1:6443"}, nil); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if solver.client == nil {
		t.Fatal("Initialize did not set the Kubernetes client")
	}
}

func TestInitializeRejectsAnInvalidHost(t *testing.T) {
	solver := &netcupDNSProviderSolver{}

	if err := solver.Initialize(&rest.Config{Host: "http://[::1"}, nil); err == nil {
		t.Fatal("Initialize should reject a malformed host")
	}
	if solver.client != nil {
		t.Error("a failed Initialize must not leave a client behind")
	}
}

// main refuses to start without GROUP_NAME. The webhook server itself is not
// started in tests, because it blocks.
func TestMainRefusesToStartWithoutGroupName(t *testing.T) {
	previous := GroupName
	GroupName = ""
	t.Cleanup(func() { GroupName = previous })

	defer func() {
		if recover() == nil {
			t.Fatal("main should panic when GROUP_NAME is empty")
		}
	}()
	main()
}
