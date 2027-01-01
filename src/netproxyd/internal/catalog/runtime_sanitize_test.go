package catalog

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pluginProviderFixture = `{
  "outbounds": [
    {"type":"shadowsocks","tag":"alias-node","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=tls;obfs-host=example.invalid"},
    {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"},
    {"type":"socks","tag":"good-node","server":"example.invalid","server_port":1080}
  ]
}`

func TestBuildRuntimePreparedSanitizesLegacyProvider(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	pluginDir := filepath.Join(root, "plugins")
	originalPath := filepath.Join(pluginDir, "provider.json")
	if err := os.WriteFile(originalPath, []byte(pluginProviderFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(pluginDir, "meta.json"), 3)

	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	result, report, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.GroupCount != 2 || result.NodeCount != 3 {
		t.Fatalf("unexpected runtime result: %#v", result)
	}
	if len(report.Groups) != 1 || report.Groups[0].ID != "plugins" || report.Groups[0].Name != "插件订阅" {
		t.Fatalf("unexpected sanitize report: %#v", report)
	}
	if len(report.Groups[0].Normalized) != 1 || report.Groups[0].Normalized[0] != "alias-node" {
		t.Fatalf("unexpected normalized nodes: %#v", report.Groups[0].Normalized)
	}
	if len(report.Groups[0].Dropped) != 1 || report.Groups[0].Dropped[0].Source != "unsupported-node" ||
		report.Groups[0].Dropped[0].Code != "node.plugin_unsupported" {
		t.Fatalf("unexpected dropped nodes: %#v", report.Groups[0].Dropped)
	}

	providers := runtimeProviderPaths(t, result.Providers)
	copyPath := providers["插件订阅"]
	if copyPath == originalPath || !strings.HasPrefix(copyPath, filepath.Join(runtimeDir, "providers")+string(filepath.Separator)) {
		t.Fatalf("unexpected plugin provider path: %q", copyPath)
	}
	if providers["本地配置"] != filepath.Join(root, "default", "provider.json") {
		t.Fatalf("clean provider should keep catalog path: %q", providers["本地配置"])
	}
	copyContent := readFile(t, copyPath)
	if strings.Contains(copyContent, "simple-obfs") || strings.Contains(copyContent, "not-a-plugin") {
		t.Fatalf("copy still contains invalid plugin names: %s", copyContent)
	}
	for _, expected := range []string{`"plugin": "obfs-local"`, `"plugin_opts": "obfs=tls;obfs-host=example.invalid"`, `"tag": "good-node"`} {
		if !strings.Contains(copyContent, expected) {
			t.Fatalf("copy missing %q: %s", expected, copyContent)
		}
	}
	original := readFile(t, originalPath)
	if !strings.Contains(original, "simple-obfs") || !strings.Contains(original, "not-a-plugin") {
		t.Fatal("catalog provider was modified")
	}
	copies, err := filepath.Glob(filepath.Join(runtimeDir, "providers", "*.json"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("unexpected runtime provider copies: %v %v", copies, err)
	}
}

func TestBuildRuntimePreparedDropsGroupWithOnlyUnsupportedPlugins(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	if err := os.WriteFile(filepath.Join(root, "plugins", "provider.json"), []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"}
	  ]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 1)

	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	result, report, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.GroupCount != 1 || result.NodeCount != 1 {
		t.Fatalf("bad group was not dropped: %#v", result)
	}
	providers := runtimeProviderPaths(t, result.Providers)
	if len(providers) != 1 || providers["本地配置"] == "" {
		t.Fatalf("unexpected providers: %#v", providers)
	}
	if len(report.Groups) != 1 || report.Groups[0].ID != "plugins" || len(report.Groups[0].Dropped) != 1 {
		t.Fatalf("unexpected sanitize report: %#v", report)
	}
	if copies, err := filepath.Glob(filepath.Join(runtimeDir, "providers", "*.json")); err != nil || len(copies) != 0 {
		t.Fatalf("dropped group should not create runtime copies: %v %v", copies, err)
	}
	original := readFile(t, filepath.Join(root, "plugins", "provider.json"))
	if !strings.Contains(original, "not-a-plugin") {
		t.Fatal("catalog provider was modified")
	}
}

func TestBuildRuntimePreparedKeepsCleanProviderPath(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	cleanPath := filepath.Join(root, "plugins", "provider.json")
	if err := os.WriteFile(cleanPath, []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"obfs","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"obfs-local"},
	    {"type":"shadowsocks","tag":"v2ray","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"v2ray-plugin"}
	  ]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 2)

	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	result, report, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.GroupCount != 2 || result.NodeCount != 3 {
		t.Fatalf("unexpected runtime result: %#v", result)
	}
	if len(report.Groups) != 0 {
		t.Fatalf("unexpected sanitize report: %#v", report)
	}
	if providers := runtimeProviderPaths(t, result.Providers); providers["插件订阅"] != cleanPath {
		t.Fatalf("clean provider should keep catalog path: %q", providers["插件订阅"])
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "providers")); !os.IsNotExist(err) {
		t.Fatalf("clean provider should not create runtime copies: %v", err)
	}
}

func TestBuildRuntimePreparedCopiesAreContentAddressed(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	pluginPath := filepath.Join(root, "plugins", "provider.json")
	if err := os.WriteFile(pluginPath, []byte(`{"outbounds":[
	  {"type":"shadowsocks","tag":"alias-node","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=tls;obfs-host=example.invalid"}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 1)

	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	first, _, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	firstPath := runtimeProviderPaths(t, first.Providers)["插件订阅"]
	firstContent := readFile(t, firstPath)

	if err := os.WriteFile(pluginPath, []byte(`{"outbounds":[
	  {"type":"shadowsocks","tag":"alias-node","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=http;obfs-host=example.invalid"},
	  {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"}
	]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	secondPath := runtimeProviderPaths(t, second.Providers)["插件订阅"]
	if secondPath == firstPath {
		t.Fatalf("changed provider content reused runtime copy path: %q", secondPath)
	}
	if readFile(t, firstPath) != firstContent {
		t.Fatal("old runtime provider copy was overwritten")
	}
	if second.NodeCount != 2 {
		t.Fatalf("unexpected second runtime node count: %#v", second)
	}
}

func TestCleanupRuntimeProviders(t *testing.T) {
	root := t.TempDir()
	writeGroup(t, root, "default", "本地配置", "local", "LOCAL")
	writeGroup(t, root, "plugins", "插件订阅", "subscription", "PLACEHOLDER")
	pluginPath := filepath.Join(root, "plugins", "provider.json")
	if err := os.WriteFile(pluginPath, []byte(pluginProviderFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	updateNodeCount(t, filepath.Join(root, "plugins", "meta.json"), 3)

	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	result, _, err := BuildRuntimePrepared(context.Background(), root, runtimeDir, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := runtimeProviderPaths(t, result.Providers)["插件订阅"]
	CleanupRuntimeProviders(runtimeDir)
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatalf("runtime provider copy was not removed: %v", err)
	}
	if _, err := os.Stat(pluginPath); err != nil {
		t.Fatalf("catalog provider was removed: %v", err)
	}
}

func runtimeProviderPaths(t *testing.T, providers []jsontext.Value) map[string]string {
	t.Helper()
	result := make(map[string]string, len(providers))
	for _, provider := range providers {
		var item struct {
			Tag  string `json:"tag"`
			Path string `json:"path"`
		}
		if err := json.Unmarshal(provider, &item); err != nil {
			t.Fatalf("parse provider: %v", err)
		}
		result[item.Tag] = item.Path
	}
	return result
}
