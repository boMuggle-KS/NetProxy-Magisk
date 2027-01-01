package provider_test

import (
	"reflect"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/provider"
)

func TestNormalizeSIP003Plugin(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"simple-obfs", "obfs-local"},
		{"Simple-Obfs", "obfs-local"},
		{" simple-obfs ", "obfs-local"},
		{" obfs-local ", "obfs-local"},
		{"OBFS-LOCAL", "obfs-local"},
		{"V2RAY-PLUGIN", "v2ray-plugin"},
		{"v2ray-plugin", "v2ray-plugin"},
		{"not-a-plugin", "not-a-plugin"},
		{"  not-a-plugin  ", "not-a-plugin"},
		{"", ""},
		{"   ", ""},
	} {
		if got := provider.NormalizeSIP003Plugin(test.input); got != test.want {
			t.Fatalf("NormalizeSIP003Plugin(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestSupportedSIP003Plugin(t *testing.T) {
	for _, test := range []struct {
		input string
		want  bool
	}{
		{"simple-obfs", true},
		{"Simple-Obfs", true},
		{"obfs-local", true},
		{" obfs-local ", true},
		{"V2RAY-PLUGIN", true},
		{"v2ray-plugin", true},
		{"obfs", false},
		{"not-a-plugin", false},
		{"", false},
	} {
		if got := provider.SupportedSIP003Plugin(test.input); got != test.want {
			t.Fatalf("SupportedSIP003Plugin(%q) = %v, want %v", test.input, got, test.want)
		}
	}
}

func TestSanitizeSIP003NormalizesAndDrops(t *testing.T) {
	aliasOptions := &option.ShadowsocksOutboundOptions{
		Plugin: " simple-obfs ", PluginOptions: "obfs=tls;obfs-host=example.com",
	}
	document := provider.Document{Outbounds: []option.Outbound{
		{
			Type: C.TypeShadowsocks, Tag: "alias",
			Options: aliasOptions,
		},
		{
			Type: C.TypeShadowsocks, Tag: "canonical",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "obfs-local", PluginOptions: "obfs=http"},
		},
		{
			Type: C.TypeShadowsocks, Tag: "v2ray",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "V2RAY-PLUGIN", PluginOptions: "tls;host=example.com"},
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
	if len(got.Outbounds) != 4 {
		t.Fatalf("expected four outbounds, got %#v", got.Outbounds)
	}
	if aliasOptions.Plugin != " simple-obfs " {
		t.Fatal("SanitizeSIP003 修改了调用方传入的选项")
	}
	alias, loaded := findOutbound(got, "alias")
	if !loaded {
		t.Fatal("alias node was dropped")
	}
	aliasOptions = alias.Options.(*option.ShadowsocksOutboundOptions)
	if aliasOptions.Plugin != "obfs-local" || aliasOptions.PluginOptions != "obfs=tls;obfs-host=example.com" {
		t.Fatalf("alias options were not preserved: %#v", aliasOptions)
	}
	v2ray, loaded := findOutbound(got, "v2ray")
	if !loaded {
		t.Fatal("v2ray node was dropped")
	}
	v2rayOptions := v2ray.Options.(*option.ShadowsocksOutboundOptions)
	if v2rayOptions.Plugin != "v2ray-plugin" || v2rayOptions.PluginOptions != "tls;host=example.com" {
		t.Fatalf("v2ray options were not preserved: %#v", v2rayOptions)
	}
	if _, loaded := findOutbound(got, "unsupported"); loaded {
		t.Fatal("unsupported plugin node was not dropped")
	}
	if !reflect.DeepEqual(report.Normalized, []string{"alias", "v2ray"}) {
		t.Fatalf("unexpected normalized report: %#v", report.Normalized)
	}
	if len(report.Dropped) != 1 || report.Dropped[0].Code != "node.plugin_unsupported" ||
		report.Dropped[0].Source != "unsupported" || report.Dropped[0].Index != 4 ||
		!strings.Contains(report.Dropped[0].Message, "not-a-plugin") {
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
		{
			Type: C.TypeShadowsocks, Tag: "plain",
			Options: &option.ShadowsocksOutboundOptions{},
		},
	}}
	got, report := provider.SanitizeSIP003(document)
	if len(got.Outbounds) != 3 || len(report.Normalized) != 0 || len(report.Dropped) != 0 {
		t.Fatalf("supported plugins changed: %#v %#v", got.Outbounds, report)
	}
}

func TestSanitizeSIP003DropsAllUnsupported(t *testing.T) {
	document := provider.Document{Outbounds: []option.Outbound{
		{
			Type: C.TypeShadowsocks, Tag: "bad",
			Options: &option.ShadowsocksOutboundOptions{Plugin: "not-a-plugin"},
		},
	}}
	got, report := provider.SanitizeSIP003(document)
	if len(got.Outbounds) != 0 || len(report.Dropped) != 1 || report.Dropped[0].Source != "bad" {
		t.Fatalf("全部不支持的节点应被跳过并保留诊断: %#v %#v", got.Outbounds, report)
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
