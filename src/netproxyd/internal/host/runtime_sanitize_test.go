package host

import (
	"context"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/catalog"
	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/paths"
)

const hostPluginProviderFixture = `{
  "outbounds": [
    {"type":"shadowsocks","tag":"alias-node","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=tls;obfs-host=example.invalid"},
    {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"},
    {"type":"socks","tag":"good-node","server":"example.invalid","server_port":1080}
  ]
}`

func prepareHostPluginFixture(t *testing.T) Options {
	t.Helper()
	options := catalogFixture(t)
	if err := os.MkdirAll(filepath.Dir(options.InboundConfig), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.InboundConfig, []byte(testInboundConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := catalog.InitializeGroup(t.Context(), catalog.GroupOptions{
		Root: options.CatalogRoot, GroupID: "plugins", Name: "插件订阅", Type: "subscription", URL: "https://example.invalid/",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.AppendNode(t.Context(), catalog.MutationOptions{
		GroupDir: filepath.Join(options.CatalogRoot, "plugins"), GroupID: "plugins", Type: "subscription",
		Input: "socks://127.0.0.1:1081#PLACEHOLDER",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(options.CatalogRoot, "plugins", "provider.json"), []byte(hostPluginProviderFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	return options
}

func TestPrepareProjectsSanitizedRuntimeProvider(t *testing.T) {
	options := prepareHostPluginFixture(t)
	prepared, err := Prepare(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.GroupCount != 2 || prepared.NodeCount != 4 {
		t.Fatalf("unexpected prepare result: %#v", prepared.RuntimeResult)
	}
	content, err := os.ReadFile(paths.RuntimeConfig(options.RuntimeDir))
	if err != nil {
		t.Fatal(err)
	}
	var runtime struct {
		Providers []struct {
			Tag  string `json:"tag"`
			Path string `json:"path"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(content, &runtime); err != nil {
		t.Fatal(err)
	}
	providerPaths := make(map[string]string, len(runtime.Providers))
	for _, item := range runtime.Providers {
		providerPaths[item.Tag] = item.Path
	}
	catalogPath := filepath.Join(options.CatalogRoot, "plugins", "provider.json")
	copyPath := providerPaths["插件订阅"]
	if copyPath == catalogPath || !strings.HasPrefix(copyPath, filepath.Join(options.RuntimeDir, "providers")+string(filepath.Separator)) {
		t.Fatalf("unexpected runtime provider path: %q", copyPath)
	}
	if providerPaths["本地配置"] != filepath.Join(options.CatalogRoot, "default", "provider.json") {
		t.Fatalf("clean provider should use catalog path: %q", providerPaths["本地配置"])
	}
	copyContent, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(copyContent), "simple-obfs") || strings.Contains(string(copyContent), "not-a-plugin") {
		t.Fatalf("runtime provider still contains unsupported plugin: %s", copyContent)
	}
	for _, expected := range []string{`"plugin": "obfs-local"`, `"plugin_opts": "obfs=tls;obfs-host=example.invalid"`, `"tag": "good-node"`} {
		if !strings.Contains(string(copyContent), expected) {
			t.Fatalf("runtime provider missing %q: %s", expected, copyContent)
		}
	}
	original, err := os.ReadFile(catalogPath)
	if err != nil || !strings.Contains(string(original), "simple-obfs") || !strings.Contains(string(original), "not-a-plugin") {
		t.Fatalf("catalog provider was modified: %v %s", err, original)
	}
	if err := cleanupRuntimeFiles(options); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatalf("runtime provider copy was not cleaned up: %v", err)
	}
	if _, err := os.Stat(paths.RuntimeConfig(options.RuntimeDir)); !os.IsNotExist(err) {
		t.Fatalf("runtime config was not cleaned up: %v", err)
	}
	if _, err := os.Stat(catalogPath); err != nil {
		t.Fatalf("cleanup removed catalog provider: %v", err)
	}
}

func TestRuntimeProviderSanitizedDetectsCopyPath(t *testing.T) {
	options := catalogFixture(t)
	if err := catalog.InitializeGroup(t.Context(), catalog.GroupOptions{
		Root: options.CatalogRoot, GroupID: "plugins", Name: "插件订阅", Type: "subscription", URL: "https://example.invalid/",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(options.RuntimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runtimePath := paths.RuntimeConfig(options.RuntimeDir)
	catalogPath := filepath.Join(options.CatalogRoot, "plugins", "provider.json")
	writeProviders := func(path string) {
		t.Helper()
		content, err := json.Marshal(map[string]any{
			"providers": []map[string]any{{"type": "local", "tag": "插件订阅", "path": path}},
		}, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(runtimePath, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeProviders(catalogPath)
	if runtimeProviderSanitized(context.Background(), options, "plugins") {
		t.Fatal("catalog provider path was treated as sanitized")
	}
	writeProviders(filepath.Join(options.RuntimeDir, "providers", "plugins-fixture.json"))
	if !runtimeProviderSanitized(context.Background(), options, "plugins") {
		t.Fatal("runtime provider copy path was not detected")
	}
	if err := os.Remove(runtimePath); err != nil {
		t.Fatal(err)
	}
	if runtimeProviderSanitized(context.Background(), options, "plugins") {
		t.Fatal("missing runtime config was treated as sanitized")
	}
}
