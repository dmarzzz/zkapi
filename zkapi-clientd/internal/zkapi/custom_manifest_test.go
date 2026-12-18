package zkapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const customInferenceBase = "https://inference.lunar.test/v1"

// writeCustomManifest writes a custom network's manifest, derived from the
// deployed Sepolia fixture, and points DeploymentManifestEnv at it.
// keySource nil leaves ephemeral_key_source out.
func writeCustomManifest(t *testing.T, keySource *string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/deployed/deployments/sepolia.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["chain_id"] = 31337
	manifest["deployment_id"] = "lunar-custom-test"
	privacy := map[string]any{"issuer_url": "https://issuer.lunar.test", "verifier_url": "https://verifier.lunar.test", "openrouter_inference_base": customInferenceBase}
	if keySource != nil {
		privacy["ephemeral_key_source"] = *keySource
	}
	manifest["privacy_mode"] = privacy
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(DeploymentManifestEnv, path)
	return path
}

func companionCommandFor(t *testing.T, network string) *exec.Cmd {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := CompanionCommand(context.Background(), Config{Network: network, BridgeToken: testBridgeToken, HTTPClient: &http.Client{}}, CompanionConfig{Binary: binary, SetupDir: devSetupDir, StateDir: t.TempDir(), ProxyURL: "http://bridge:private-local-token@127.0.0.1:8791"})
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

// checkCompanionPolicy runs the handshake against a companion whose status
// reports requireOA.
func checkCompanionPolicy(t *testing.T, network string, requireOA bool) error {
	t.Helper()
	policy := testPolicy(network)
	policy["require_oa_org_key_source"] = requireOA
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(policy)
	}))
	t.Cleanup(local.Close)
	client, err := New(Config{Network: network, ClientURL: local.URL, BridgeToken: testBridgeToken, HTTPClient: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	return client.Check(context.Background())
}

func assertCompanionKeyPolicy(t *testing.T, cmd *exec.Cmd, requireOA bool, inference string) {
	t.Helper()
	if slices.Contains(cmd.Args, "--require-oa-org-key-source") != requireOA {
		t.Fatalf("companion OA flag is not %v: %v", requireOA, cmd.Args)
	}
	want := "ZKAPI_REQUIRE_OA_ORG_KEY_SOURCE=false"
	if requireOA {
		want = "ZKAPI_REQUIRE_OA_ORG_KEY_SOURCE=true"
	}
	at := slices.IndexFunc(cmd.Env, func(entry string) bool { return strings.HasPrefix(entry, "ZKAPI_REQUIRE_OA_ORG_KEY_SOURCE=") })
	if at < 0 || cmd.Env[at] != want {
		t.Fatalf("companion environment lacks %s", want)
	}
	at = slices.Index(cmd.Args, "--openrouter-inference-base")
	if at < 0 || cmd.Args[at+1] != inference {
		t.Fatalf("companion inference base is not %s: %v", inference, cmd.Args)
	}
}

func TestCustomManifestLoads(t *testing.T) {
	direct := "direct"
	writeCustomManifest(t, &direct)
	if chain, err := ChainID("custom"); err != nil || chain != 31337 {
		t.Fatalf("custom chain %d, %v", chain, err)
	}
	// Stock callers always pass --network; the file replaces their manifest.
	for _, network := range []string{"custom", "sepolia", "mainnet"} {
		info, err := PackagedDeployment(network)
		if err != nil || info.ID != "lunar-custom-test" || info.ChainID != 31337 || !info.Deployed || info.Display != "zkAPI deployment lunar-custom-test" {
			t.Fatalf("%s: %+v, %v", network, info, err)
		}
		deployment, _, err := deployedDeployment(network)
		if err != nil || deployment.requiresOAKeySource() {
			t.Fatalf("%s: a direct manifest requires OA keys: %v", network, err)
		}
	}
	client, err := New(Config{Network: "custom", BridgeToken: testBridgeToken, HTTPClient: &http.Client{}})
	if err != nil || client.config.InferenceBaseURL != customInferenceBase {
		t.Fatalf("inference base not from the manifest: %v", err)
	}
	t.Setenv(DeploymentManifestEnv, filepath.Join(t.TempDir(), "missing.json"))
	if _, err := PackagedDeployment("custom"); err == nil {
		t.Fatal("a missing manifest file loaded")
	}
}

func TestCustomManifestWithDirectKeysAcceptsDirectCompanion(t *testing.T) {
	direct := "direct"
	writeCustomManifest(t, &direct)
	assertCompanionKeyPolicy(t, companionCommandFor(t, "custom"), false, customInferenceBase)
	if err := checkCompanionPolicy(t, "custom", false); err != nil {
		t.Fatalf("direct companion refused: %v", err)
	}
	// A companion enforcing OA keys would refuse every direct lease.
	var policyErr *Error
	if err := checkCompanionPolicy(t, "custom", true); !errors.As(err, &policyErr) || policyErr.Code != "companion_policy_mismatch" {
		t.Fatalf("OA companion accepted on a direct deployment: %v", err)
	}
}

func TestCustomManifestWithoutDirectSourceRequiresOAKeys(t *testing.T) {
	empty, other := "", "oa_org"
	for _, source := range []*string{nil, &empty, &other} {
		writeCustomManifest(t, source)
		deployment, _, err := deployedDeployment("custom")
		if err != nil || !deployment.requiresOAKeySource() {
			t.Fatalf("source %v does not require OA keys: %v", source, err)
		}
		assertCompanionKeyPolicy(t, companionCommandFor(t, "custom"), true, customInferenceBase)
		if err := checkCompanionPolicy(t, "custom", false); err == nil {
			t.Fatalf("source %v accepted a companion without the OA requirement", source)
		}
	}
}

func TestEmbeddedOAManifestsUnchanged(t *testing.T) {
	t.Setenv(DeploymentManifestEnv, "")
	if chain, err := ChainID("mainnet"); err != nil || chain != 1 {
		t.Fatalf("mainnet chain %d, %v", chain, err)
	}
	if chain, err := ChainID("sepolia"); err != nil || chain != 11155111 {
		t.Fatalf("sepolia chain %d, %v", chain, err)
	}
	if _, err := ChainID("custom"); err == nil {
		t.Fatal("custom resolved without a manifest")
	}
	for _, fsys := range []string{"packaged", "deployed"} {
		for _, network := range []string{"mainnet", "sepolia"} {
			if fsys == "packaged" {
				restore := SetPackagedDeploymentsForTesting(deploymentFiles)
				deployment, _, err := pinnedDeployment(network)
				restore()
				if err != nil || deployment.Privacy.EphemeralKeySource != "oa_org" || !deployment.requiresOAKeySource() || deployment.Privacy.OpenRouterInferenceBase != DefaultInferenceBaseURL {
					t.Fatalf("packaged %s: %v", network, err)
				}
				continue
			}
			assertCompanionKeyPolicy(t, companionCommandFor(t, network), true, DefaultInferenceBaseURL)
			if err := checkCompanionPolicy(t, network, true); err != nil {
				t.Fatalf("%s OA companion refused: %v", network, err)
			}
			var policyErr *Error
			if err := checkCompanionPolicy(t, network, false); !errors.As(err, &policyErr) || policyErr.Code != "companion_policy_mismatch" {
				t.Fatalf("%s accepted a companion without the OA requirement: %v", network, err)
			}
		}
	}
}

// companionEnv is the value the companion sees for key (the last entry wins).
func companionEnv(t *testing.T, cmd *exec.Cmd, key string) string {
	t.Helper()
	at := -1
	for i, entry := range cmd.Env {
		if strings.HasPrefix(entry, key+"=") {
			at = i
		}
	}
	if at < 0 {
		t.Fatalf("companion environment lacks %s", key)
	}
	return strings.TrimPrefix(cmd.Env[at], key+"=")
}

func TestCustomManifestLoopbackEndpointsBypassTheBridge(t *testing.T) {
	direct := "direct"
	path := writeCustomManifest(t, &direct)
	// Public endpoints all go through the HTTPS bridge.
	cmd := companionCommandFor(t, "custom")
	if got := companionEnv(t, cmd, "NO_PROXY"); got != "" {
		t.Fatalf("public custom endpoints bypass the bridge: NO_PROXY=%q", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["rpc_url"] = "https://127.0.0.1:18711"
	manifest["protocol_server_url"] = "https://127.0.0.1:18712"
	manifest["indexer_url"] = "https://127.0.0.1:18713"
	manifest["privacy_mode"] = map[string]any{"ephemeral_key_source": "direct", "issuer_url": "https://127.0.0.1:18714", "verifier_url": "https://127.0.0.1:18715", "openrouter_inference_base": "https://127.0.0.1:18714/v1"}
	if raw, err = json.Marshal(manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd = companionCommandFor(t, "custom")
	for _, key := range []string{"NO_PROXY", "no_proxy"} {
		if got := companionEnv(t, cmd, key); got != "127.0.0.1" {
			t.Fatalf("%s=%q, want the loopback host", key, got)
		}
	}
	if got := companionEnv(t, cmd, "HTTPS_PROXY"); got != "http://bridge:private-local-token@127.0.0.1:8791" {
		t.Fatalf("other destinations left the bridge: HTTPS_PROXY=%q", got)
	}
	if got := loopbackHosts("https://[::1]:1/", "https://127.0.0.1:2", "http://127.0.0.2:3", "https://localhost:4", "https://10.0.0.1", "https://127.0.0.1:5"); got != "127.0.0.1,::1" {
		t.Fatalf("loopbackHosts = %q", got)
	}
}

func TestOAManifestsKeepEmptyNoProxy(t *testing.T) {
	t.Setenv(DeploymentManifestEnv, "")
	for _, network := range []string{"mainnet", "sepolia"} {
		cmd := companionCommandFor(t, network)
		for _, key := range []string{"NO_PROXY", "no_proxy"} {
			if got := companionEnv(t, cmd, key); got != "" {
				t.Fatalf("%s: %s=%q", network, key, got)
			}
		}
	}
}

// The OA Sepolia password belongs to the packaged Sepolia deployment. A
// manifest file names another operator's server, even on Sepolia's own chain:
// neither that server nor the companion may ever see the password.
func TestCustomManifestNeverReceivesTheTestnetPassword(t *testing.T) {
	const password = "oa-shared-secret"
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get(TestnetPasswordHeader) != "" {
			t.Error("the custom operator's server received the OA password")
		}
		_, _ = w.Write([]byte(`{"authenticated":true}`))
	}))
	defer server.Close()
	t.Setenv("OA_ZKAPI_TESTNET_PASSWORD", password)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	passed := func(network string) bool {
		t.Helper()
		cmd, err := CompanionCommand(context.Background(), Config{Network: network, BridgeToken: testBridgeToken, HTTPClient: &http.Client{}}, CompanionConfig{Binary: binary, SetupDir: devSetupDir, StateDir: t.TempDir(), ProxyURL: "http://bridge:private-local-token@127.0.0.1:8791", TestnetPassword: password})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(cmd.Env, func(entry string) bool { return strings.Contains(entry, password) })
	}
	t.Setenv(DeploymentManifestEnv, "")
	if !UsesTestnetPassword("sepolia") || UsesTestnetPassword("mainnet") || !passed("sepolia") || passed("mainnet") {
		t.Fatal("the packaged deployments changed their password handling")
	}
	direct := "direct"
	path := writeCustomManifest(t, &direct)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["protocol_server_url"] = server.URL
	for _, chain := range []int{31337, 11155111} {
		manifest["chain_id"] = chain
		if raw, err = json.Marshal(manifest); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		for _, network := range []string{"sepolia", "mainnet", "custom"} {
			if _, _, err := deployedDeployment(network); err != nil {
				t.Fatal(err)
			}
			if err := CheckTestnetPassword(context.Background(), network, password, server.Client()); err != nil || UsesTestnetPassword(network) {
				t.Fatalf("%s on chain %d: password check ran for a manifest file: %v", network, chain, err)
			}
			if passed(network) {
				t.Fatalf("%s on chain %d: the companion received the OA password", network, chain)
			}
		}
	}
	if requests != 0 {
		t.Fatalf("the custom operator's server got %d password checks", requests)
	}
}
