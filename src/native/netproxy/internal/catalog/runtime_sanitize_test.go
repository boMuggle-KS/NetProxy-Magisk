package catalog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	json "encoding/json/v2"

	moduleconfig "github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/config"
)

const pluginProviderFixture = `{
  "outbounds": [
    {"type":"shadowsocks","tag":"alias-node","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=tls;obfs-host=example.com"},
    {"type":"shadowsocks","tag":"unsupported-node","server":"example.com","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"},
    {"type":"socks","tag":"good-node","server":"example.com","server_port":1080}
  ]
}`

func TestBuildRuntimeSanitizesLegacyProvider(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	pluginDir := filepath.Join(root, "plugins")
	if err := os.WriteFile(filepath.Join(pluginDir, "provider.json"), []byte(pluginProviderFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(pluginDir, "meta.json"), 3)

	providersPath := filepath.Join(root, "runtime", "providers.json")
	outboundsPath := filepath.Join(root, "runtime", "outbounds.json")
	result, err := BuildRuntime(context.Background(), RuntimeOptions{
		Root: root, ProvidersOutput: providersPath, OutboundsOutput: outboundsPath,
		Selection: moduleconfig.Selection{ActiveGroupID: "plugins"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.NodeCount != 3 || result.GroupCount != 2 || result.ActiveGroup != "plugins" {
		t.Fatalf("unexpected runtime result: %#v", result)
	}
	copyPath := filepath.Join(root, "runtime", "providers", "plugins.json")
	copyContent := readFile(t, copyPath)
	if strings.Contains(copyContent, "simple-obfs") || strings.Contains(copyContent, "not-a-plugin") {
		t.Fatalf("copy still contains invalid plugin names: %s", copyContent)
	}
	if !strings.Contains(copyContent, `"plugin": "obfs-local"`) || !strings.Contains(copyContent, `"tag": "good-node"`) {
		t.Fatalf("copy lost normalized or good node: %s", copyContent)
	}
	original := readFile(t, filepath.Join(pluginDir, "provider.json"))
	if !strings.Contains(original, "simple-obfs") || !strings.Contains(original, "not-a-plugin") {
		t.Fatal("catalog provider was modified")
	}
	providers := readRuntimeProviders(t, providersPath)
	if providers["插件订阅"] != copyPath {
		t.Fatalf("unexpected plugin provider path: %q != %q", providers["插件订阅"], copyPath)
	}
	if providers["本地配置"] != filepath.Join(root, "default", "provider.json") {
		t.Fatalf("clean provider should keep catalog path: %q", providers["本地配置"])
	}
	manifest, err := ReadRuntimeSanitizeManifest(filepath.Join(root, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Groups) != 1 || manifest.Groups[0].ID != "plugins" {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
	if len(manifest.Groups[0].Normalized) != 1 || manifest.Groups[0].Normalized[0] != "alias-node" {
		t.Fatalf("unexpected normalized nodes: %#v", manifest.Groups[0].Normalized)
	}
	if len(manifest.Groups[0].Dropped) != 1 || manifest.Groups[0].Dropped[0].Source != "unsupported-node" {
		t.Fatalf("unexpected dropped nodes: %#v", manifest.Groups[0].Dropped)
	}
	if sanitized, err := RuntimeGroupSanitized(filepath.Join(root, "runtime"), "plugins"); err != nil || !sanitized {
		t.Fatalf("RuntimeGroupSanitized(plugins) = %v, %v", sanitized, err)
	}
	if sanitized, err := RuntimeGroupSanitized(filepath.Join(root, "runtime"), "default"); err != nil || sanitized {
		t.Fatalf("RuntimeGroupSanitized(default) = %v, %v", sanitized, err)
	}
}

func TestBuildRuntimeKeepsCleanProviderPath(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	if err := os.WriteFile(filepath.Join(root, "plugins", "provider.json"), []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"obfs","server":"example.com","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"obfs-local"},
	    {"type":"shadowsocks","tag":"v2ray","server":"example.com","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"v2ray-plugin"}
	  ]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 2)
	providersPath := filepath.Join(root, "runtime", "providers.json")
	outboundsPath := filepath.Join(root, "runtime", "outbounds.json")
	result, err := BuildRuntime(context.Background(), RuntimeOptions{
		Root: root, ProvidersOutput: providersPath, OutboundsOutput: outboundsPath,
		Selection: moduleconfig.Selection{ActiveGroupID: "plugins"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.NodeCount != 3 {
		t.Fatalf("unexpected node count: %d", result.NodeCount)
	}
	providers := readRuntimeProviders(t, providersPath)
	if providers["插件订阅"] != filepath.Join(root, "plugins", "provider.json") {
		t.Fatalf("clean provider should keep catalog path: %q", providers["插件订阅"])
	}
	manifest, err := ReadRuntimeSanitizeManifest(filepath.Join(root, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Groups) != 0 {
		t.Fatalf("unexpected manifest groups: %#v", manifest.Groups)
	}
	if _, err := os.Stat(filepath.Join(root, "runtime", "providers", "plugins.json")); !os.IsNotExist(err) {
		t.Fatalf("clean provider should not create runtime copy: %v", err)
	}
}

func TestBuildRuntimeDropsGroupWithOnlyUnsupportedPlugins(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	if err := os.WriteFile(filepath.Join(root, "plugins", "provider.json"), []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"unsupported-node","server":"example.com","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"}
	  ]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 1)
	providersPath := filepath.Join(root, "runtime", "providers.json")
	outboundsPath := filepath.Join(root, "runtime", "outbounds.json")
	result, err := BuildRuntime(context.Background(), RuntimeOptions{
		Root: root, ProvidersOutput: providersPath, OutboundsOutput: outboundsPath,
		Selection: moduleconfig.Selection{ActiveGroupID: "plugins"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ActiveGroup != "default" || result.GroupCount != 1 || result.NodeCount != 1 {
		t.Fatalf("bad group was not dropped: %#v", result)
	}
	if providers := readRuntimeProviders(t, providersPath); len(providers) != 1 || providers["本地配置"] == "" {
		t.Fatalf("unexpected providers: %#v", providers)
	}
	manifest, err := ReadRuntimeSanitizeManifest(filepath.Join(root, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Groups) != 1 || manifest.Groups[0].ID != "plugins" || len(manifest.Groups[0].Dropped) != 1 {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
}

func TestBuildRuntimeAllowEmptyWritesEmptyManifest(t *testing.T) {
	root := t.TempDir()
	providersPath := filepath.Join(root, "runtime", "providers.json")
	outboundsPath := filepath.Join(root, "runtime", "outbounds.json")
	if _, err := BuildRuntime(context.Background(), RuntimeOptions{
		Root: root, ProvidersOutput: providersPath, OutboundsOutput: outboundsPath, AllowEmpty: true,
	}); err != nil {
		t.Fatal(err)
	}
	manifest, err := ReadRuntimeSanitizeManifest(filepath.Join(root, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Groups) != 0 {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
}

func readRuntimeProviders(t *testing.T, path string) map[string]string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Providers []struct {
			Tag  string `json:"tag"`
			Path string `json:"path"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatalf("parse providers: %v", err)
	}
	result := make(map[string]string, len(document.Providers))
	for _, item := range document.Providers {
		result[item.Tag] = item.Path
	}
	return result
}
