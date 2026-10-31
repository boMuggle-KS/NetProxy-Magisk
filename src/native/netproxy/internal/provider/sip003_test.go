package provider_test

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/provider"
)

func TestNormalizeSIP003Plugin(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"simple-obfs", "obfs-local"},
		{"Simple-Obfs", "obfs-local"},
		{" obfs-local ", "obfs-local"},
		{"V2RAY-PLUGIN", "v2ray-plugin"},
		{"v2ray-plugin", "v2ray-plugin"},
		{"not-a-plugin", "not-a-plugin"},
		{"", ""},
	} {
		if got := provider.NormalizeSIP003Plugin(test.input); got != test.want {
			t.Fatalf("NormalizeSIP003Plugin(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestSanitizeSIP003NormalizesAndDrops(t *testing.T) {
	document := provider.Document{Outbounds: []option.Outbound{
		{
			Type: C.TypeShadowsocks, Tag: "alias",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "simple-obfs", PluginOptions: "obfs=tls;obfs-host=example.com"},
		},
		{
			Type: C.TypeShadowsocks, Tag: "canonical",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "obfs-local", PluginOptions: "obfs=http"},
		},
		{
			Type: C.TypeShadowsocks, Tag: "unsupported",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "not-a-plugin"},
		},
		{
			Type: C.TypeSOCKS, Tag: "socks",
			Options: &option.SOCKSOutboundOptions{Server: "example.com", ServerPort: 1080},
		},
	}}
	got, report := provider.SanitizeSIP003(document)
	if len(got.Outbounds) != 3 {
		t.Fatalf("expected three outbounds, got %#v", got.Outbounds)
	}
	alias, loaded := findOutbound(got, "alias")
	if !loaded {
		t.Fatal("alias node was dropped")
	}
	aliasOptions := alias.Options.(*option.ShadowsocksOutboundOptions)
	if aliasOptions.Plugin != "obfs-local" || aliasOptions.PluginOptions != "obfs=tls;obfs-host=example.com" {
		t.Fatalf("alias options were not preserved: %#v", aliasOptions)
	}
	if _, loaded := findOutbound(got, "unsupported"); loaded {
		t.Fatal("unsupported plugin node was not dropped")
	}
	if !reflect.DeepEqual(report.Normalized, []string{"alias"}) {
		t.Fatalf("unexpected normalized report: %#v", report.Normalized)
	}
	if len(report.Dropped) != 1 || report.Dropped[0].Code != "node.plugin_unsupported" || report.Dropped[0].Source != "unsupported" {
		t.Fatalf("unexpected dropped report: %#v", report.Dropped)
	}
}

func TestSanitizeSIP003LeavesSupportedPlugins(t *testing.T) {
	document := provider.Document{Outbounds: []option.Outbound{
		{
			Type: C.TypeShadowsocks, Tag: "obfs",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "obfs-local"},
		},
		{
			Type: C.TypeShadowsocks, Tag: "v2ray",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "v2ray-plugin"},
		},
	}}
	got, report := provider.SanitizeSIP003(document)
	if len(got.Outbounds) != 2 || len(report.Normalized) != 0 || len(report.Dropped) != 0 {
		t.Fatalf("supported plugins changed: %#v %#v", got.Outbounds, report)
	}
}

func TestFileNeedsSIP003Sanitize(t *testing.T) {
	write := func(t *testing.T, name string, document provider.Document) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := provider.SaveAtomic(context.Background(), path, document); err != nil {
			t.Fatal(err)
		}
		return path
	}
	shadowsocks := func(plugin string) provider.Document {
		return provider.Document{Outbounds: []option.Outbound{{
			Type: C.TypeShadowsocks, Tag: "node",
			Options: &option.ShadowsocksOutboundOptions{
				Server: "example.com", ServerPort: 8388, Method: "aes-256-gcm", Password: "test",
				Plugin: plugin,
			},
		}}}
	}
	for _, test := range []struct {
		name     string
		document provider.Document
		want     bool
	}{
		{"alias", shadowsocks("simple-obfs"), true},
		{"case-alias", shadowsocks("Simple-Obfs"), true},
		{"unsupported", shadowsocks("not-a-plugin"), true},
		{"canonical", shadowsocks("obfs-local"), false},
		{"v2ray", shadowsocks("v2ray-plugin"), false},
		{"no-plugin", provider.Document{Outbounds: []option.Outbound{{
			Type: C.TypeSOCKS, Tag: "socks",
			Options: &option.SOCKSOutboundOptions{Server: "example.com", ServerPort: 1080},
		}}}, false},
	} {
		path := write(t, test.name+".json", test.document)
		got, err := provider.FileNeedsSIP003Sanitize(context.Background(), path)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if got != test.want {
			t.Fatalf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}

func findOutbound(document provider.Document, tag string) (option.Outbound, bool) {
	for _, outbound := range document.Outbounds {
		if outbound.Tag == tag {
			return outbound, true
		}
	}
	return option.Outbound{}, false
}
