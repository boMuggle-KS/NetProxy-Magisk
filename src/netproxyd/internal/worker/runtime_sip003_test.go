package worker

import (
	"context"
	"reflect"
	"testing"

	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/provider"
)

func TestExpectedRuntimeProviderTagsSkipsUnsupportedPlugins(t *testing.T) {
	document, err := provider.ParseDocument(context.Background(), []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"alias-node","server":"example.invalid","server_port":8388,"method":"aes-256-gcm","password":"test","plugin":"simple-obfs","plugin_opts":"obfs=tls;obfs-host=example.invalid"},
	    {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"},
	    {"type":"shadowsocks","tag":"v2ray-node","server":"example.invalid","server_port":8390,"method":"aes-256-gcm","password":"test","plugin":"V2RAY-PLUGIN"},
	    {"type":"socks","tag":"good-node","server":"example.invalid","server_port":1080}
	  ]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	expected := expectedRuntimeProviderTags(document)
	want := map[string]bool{"alias-node": true, "v2ray-node": true, "good-node": true}
	if !reflect.DeepEqual(expected, want) {
		t.Fatalf("unexpected expected tags: %#v", expected)
	}
}

func TestExpectedRuntimeProviderTagsAllUnsupported(t *testing.T) {
	document, err := provider.ParseDocument(context.Background(), []byte(`{
	  "outbounds": [
	    {"type":"shadowsocks","tag":"unsupported-node","server":"example.invalid","server_port":8389,"method":"aes-256-gcm","password":"test","plugin":"not-a-plugin"}
	  ]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	expected := expectedRuntimeProviderTags(document)
	if len(expected) != 0 {
		t.Fatalf("all-unsupported provider should expect no runtime nodes: %#v", expected)
	}
}
