package convert_test

import (
	"context"
	"strings"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/convert"
)

func TestSOCKSLink(t *testing.T) {
	result, err := convert.Content(context.Background(), "socks5://dXNlcjpwYXNz@example.com:1080#SOCKS", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Document.Outbounds) != 1 {
		t.Fatalf("expected one outbound, got %d", len(result.Document.Outbounds))
	}
	outbound := result.Document.Outbounds[0]
	if outbound.Type != C.TypeSOCKS || outbound.Tag != "SOCKS" {
		t.Fatalf("unexpected outbound: type=%q tag=%q", outbound.Type, outbound.Tag)
	}
	options := outbound.Options.(*option.SOCKSOutboundOptions)
	if options.Server != "example.com" || options.ServerPort != 1080 || options.Username != "user" || options.Password != "pass" {
		t.Fatalf("unexpected SOCKS options: %#v", options)
	}
}

func TestDuplicateTagsReceiveStableSuffix(t *testing.T) {
	content := "socks://example.com:1080#node\nsocks://example.net:1081#node"
	result, err := convert.Content(context.Background(), content, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Document.Outbounds[0].Tag != "node" || result.Document.Outbounds[1].Tag != "node_2" {
		t.Fatalf("unexpected tags: %q, %q", result.Document.Outbounds[0].Tag, result.Document.Outbounds[1].Tag)
	}
}

func TestRawSubscriptionKeepsDiagnosticLineNumbers(t *testing.T) {
	content := "# comment\r\n\r\nsocks://example.com:1080#node\r\ninvalid\ninvalid"
	result, _ := convert.Content(t.Context(), content, false)
	if len(result.Document.Outbounds) != 1 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Index != 4 || result.Diagnostics[1].Index != 5 {
		t.Fatalf("unexpected nodes or line numbers: %+v", result)
	}
}

func TestClashAnyTLSMetadataAndSessionDurations(t *testing.T) {
	result, err := convert.Content(t.Context(), `proxies:
  - {name: explicit, type: anytls, server: a.example.invalid, port: 443, password: test, client-metadata: mihomo, idle-session-check-interval: 30, idle-session-timeout: 90}
  - {name: omitted, type: anytls, server: b.example.invalid, port: 443, password: test}`, false)
	if err != nil {
		t.Fatal(err)
	}
	nodes := result.Document.Outbounds
	if len(nodes) != 2 {
		t.Fatalf("expected two AnyTLS nodes, got %d", len(nodes))
	}
	opts := nodes[0].Options.(*option.AnyTLSOutboundOptions)
	if opts.ClientMetadata == nil || *opts.ClientMetadata != "mihomo" {
		t.Error("expected client_metadata=mihomo")
	}
	check, timeout := time.Duration(opts.IdleSessionCheckInterval), time.Duration(opts.IdleSessionTimeout)
	if check != 30*time.Second || timeout != 90*time.Second {
		t.Errorf("unexpected session check interval %s and timeout %s", check, timeout)
	}
	if nodes[1].Options.(*option.AnyTLSOutboundOptions).ClientMetadata != nil {
		t.Error("unexpected client_metadata when omitted")
	}
}

func TestClashHysteria2PortsWithoutPort(t *testing.T) {
	result, err := convert.Content(t.Context(), `proxies:
  - {name: hop, type: hysteria2, server: example.invalid, ports: "20000-30000,40000-41000", password: test}`, false)
	if err != nil {
		t.Fatal(err)
	}
	options := result.Document.Outbounds[0].Options.(*option.Hysteria2OutboundOptions)
	if options.ServerPort != 0 || len(options.ServerPorts) != 2 || options.ServerPorts[0] != "20000:30000" || options.ServerPorts[1] != "40000:41000" {
		t.Fatalf("unexpected hopping ports: %d %v", options.ServerPort, options.ServerPorts)
	}
}

func TestInvalidPortReturnsDiagnostics(t *testing.T) {
	result, err := convert.Content(context.Background(), "socks://example.com:not-a-port#bad", false)
	if err == nil {
		t.Fatal("expected invalid port error")
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "link.invalid" {
		t.Fatalf("unexpected diagnostics: %#v", result.Diagnostics)
	}
}

func TestVLESSRealityLink(t *testing.T) {
	link := "vless://3c0f47e3-a464-470c-a931-36b8a8d62fd6@69.63.218.142:8443?encryption=none&security=reality&sni=it.example.com&fp=chrome&pbk=tkmyb6Xk2aYMFxrQ35q6PMULtbdIKhaYGG9yySPJbHc&sid=fc1b&type=tcp&flow=xtls-rprx-vision#vless-reality"
	result, err := convert.Content(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	outbound := result.Document.Outbounds[0]
	if outbound.Type != C.TypeVLESS || outbound.Tag != "vless-reality" {
		t.Fatalf("unexpected outbound: %#v", outbound)
	}
	options := outbound.Options.(*option.VLESSOutboundOptions)
	if options.ServerPort != 8443 || options.TLS == nil || !options.TLS.Reality.Enabled {
		t.Fatalf("Reality options were not preserved: %#v", options)
	}
}

func TestAllowInsecureIsExplicit(t *testing.T) {
	link := "https://user:pass@example.com:443#http"
	secure, err := convert.Content(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	insecure, err := convert.Content(context.Background(), link, true)
	if err != nil {
		t.Fatal(err)
	}
	secureOptions := secure.Document.Outbounds[0].Options.(*option.HTTPOutboundOptions)
	insecureOptions := insecure.Document.Outbounds[0].Options.(*option.HTTPOutboundOptions)
	if secureOptions.TLS.Insecure {
		t.Fatal("TLS verification must be enabled by default")
	}
	if !insecureOptions.TLS.Insecure {
		t.Fatal("allow-insecure did not update TLS options")
	}
}

func TestClashSimpleObfsPluginKeepsOptions(t *testing.T) {
	for _, plugin := range []string{"simple-obfs", "Simple-Obfs", "simple-obfs ", "obfs-local"} {
		t.Run(plugin, func(t *testing.T) {
			content := `proxies:
  - name: NODE
    type: ss
    server: example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: test
    plugin: "` + plugin + `"
    plugin-opts:
      mode: tls
      host: example.invalid
`
			result, err := convert.Content(context.Background(), content, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Document.Outbounds) != 1 {
				t.Fatalf("expected one outbound, got %d", len(result.Document.Outbounds))
			}
			options := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
			if options.Plugin != "obfs-local" {
				t.Fatalf("unexpected plugin: %q", options.Plugin)
			}
			pluginOptions := strings.Split(options.PluginOptions, ";")
			for _, expected := range []string{"obfs=tls", "obfs-host=example.invalid"} {
				found := false
				for _, item := range pluginOptions {
					if item == expected {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("plugin_opts %q missing %q", options.PluginOptions, expected)
				}
			}
		})
	}
}

func TestClashV2RayPluginNameAndOptions(t *testing.T) {
	content := `proxies:
  - name: v2ray
    type: ss
    server: example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: test
    plugin: " V2RAY-PLUGIN "
    plugin-opts:
      mode: websocket
      host: example.invalid
      path: /ws
`
	result, err := convert.Content(context.Background(), content, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Document.Outbounds) != 1 {
		t.Fatalf("expected one outbound, got %d", len(result.Document.Outbounds))
	}
	options := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	if options.Plugin != "v2ray-plugin" {
		t.Fatalf("unexpected plugin: %q", options.Plugin)
	}
	for _, expected := range []string{"mode=websocket", "host=example.invalid", "path=/ws"} {
		if !strings.Contains(options.PluginOptions, expected) {
			t.Fatalf("plugin_opts %q missing %q", options.PluginOptions, expected)
		}
	}
}

func TestRawSimpleObfsPluginKeepsOptions(t *testing.T) {
	link := "ss://YWVzLTI1Ni1nY206cGFzcw@example.invalid:8388?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.invalid#alias"
	result, err := convert.Content(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	options := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	if options.Plugin != "obfs-local" {
		t.Fatalf("unexpected plugin: %q", options.Plugin)
	}
	if options.PluginOptions != "obfs=http;obfs-host=example.invalid" {
		t.Fatalf("unexpected plugin_opts: %q", options.PluginOptions)
	}
}

func TestMixedRawContentSkipsUnsupportedPlugin(t *testing.T) {
	content := strings.Join([]string{
		"ss://YWVzLTI1Ni1nY206cGFzcw@example.invalid:8388?plugin=simple-obfs%3Bobfs%3Dhttp#alias",
		"ss://YWVzLTI1Ni1nY206cGFzcw@example.invalid:8389?plugin=not-a-plugin#bad",
		"socks://example.net:1080#good",
	}, "\n")
	result, err := convert.Content(context.Background(), content, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Document.Outbounds) != 2 {
		t.Fatalf("expected two outbounds, got %d", len(result.Document.Outbounds))
	}
	if result.Document.Outbounds[0].Tag != "alias" || result.Document.Outbounds[1].Tag != "good" {
		t.Fatalf("unexpected tags: %q, %q", result.Document.Outbounds[0].Tag, result.Document.Outbounds[1].Tag)
	}
	aliasOptions := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	if aliasOptions.Plugin != "obfs-local" {
		t.Fatalf("unexpected alias plugin: %q", aliasOptions.Plugin)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "node.plugin_unsupported" ||
		result.Diagnostics[0].Source != "bad" || !strings.Contains(result.Diagnostics[0].Message, "not-a-plugin") {
		t.Fatalf("unexpected diagnostics: %#v", result.Diagnostics)
	}
}

func TestOnlyUnsupportedPluginReturnsError(t *testing.T) {
	link := "ss://YWVzLTI1Ni1nY206cGFzcw@example.invalid:8388?plugin=not-a-plugin#bad"
	result, err := convert.Content(context.Background(), link, false)
	if err == nil {
		t.Fatal("expected unsupported plugin error")
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "node.plugin_unsupported" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("unexpected diagnostics: %#v", result.Diagnostics)
	}
}

func TestBoxJSONSimpleObfsPluginNormalized(t *testing.T) {
	content := `{"outbounds":[{"type":"shadowsocks","tag":"box","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=http;obfs-host=example.invalid"}]}`
	result, err := convert.Content(context.Background(), content, false)
	if err != nil {
		t.Fatal(err)
	}
	options := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	if options.Plugin != "obfs-local" {
		t.Fatalf("unexpected plugin: %q", options.Plugin)
	}
	if options.PluginOptions != "obfs=http;obfs-host=example.invalid" {
		t.Fatalf("unexpected plugin_opts: %q", options.PluginOptions)
	}
}

func TestClashUnknownPluginDroppedAndSiblingsKept(t *testing.T) {
	content := `proxies:
  - name: alias
    type: ss
    server: example.invalid
    port: 8388
    cipher: aes-256-gcm
    password: test
    plugin: simple-obfs
    plugin-opts: {mode: tls, host: example.invalid}
  - name: bad
    type: ss
    server: example.invalid
    port: 8389
    cipher: aes-256-gcm
    password: test
    plugin: not-a-plugin
  - name: good
    type: socks5
    server: example.net
    port: 1080
`
	result, err := convert.Content(context.Background(), content, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Document.Outbounds) != 2 {
		t.Fatalf("expected two outbounds, got %d", len(result.Document.Outbounds))
	}
	if result.Document.Outbounds[0].Tag != "alias" || result.Document.Outbounds[1].Tag != "good" {
		t.Fatalf("unexpected tags: %q, %q", result.Document.Outbounds[0].Tag, result.Document.Outbounds[1].Tag)
	}
	aliasOptions := result.Document.Outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	if aliasOptions.Plugin != "obfs-local" {
		t.Fatalf("unexpected alias plugin: %q", aliasOptions.Plugin)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "node.plugin_unsupported" ||
		result.Diagnostics[0].Source != "bad" || !strings.Contains(result.Diagnostics[0].Message, "not-a-plugin") {
		t.Fatalf("unexpected diagnostics: %#v", result.Diagnostics)
	}
}
