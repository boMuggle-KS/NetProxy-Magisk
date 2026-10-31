package provider

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/sagernet/sing-box/option"
)

// sing-box 只注册 obfs-local 与 v2ray-plugin 两个 SIP003 插件名。
// 机场常按 mihomo 习惯写 simple-obfs，直接透传会让核心启动时 FATAL。
var sip003PluginAliases = map[string]string{
	"simple-obfs": "obfs-local",
}

var supportedSIP003Plugins = map[string]struct{}{
	"obfs-local":   {},
	"v2ray-plugin": {},
}

// SIP003Report 描述一次 SIP003 净化中被规范或被跳过的节点。
type SIP003Report struct {
	Normalized []string     `json:"normalized,omitempty"`
	Dropped    []Diagnostic `json:"dropped,omitempty"`
}

// NormalizeSIP003Plugin 返回 sing-box 可识别的标准插件名。
// 未知名称原样返回，交给 SupportedSIP003Plugin 判定后跳过。
func NormalizeSIP003Plugin(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	if alias, loaded := sip003PluginAliases[lower]; loaded {
		return alias
	}
	if _, loaded := supportedSIP003Plugins[lower]; loaded {
		return lower
	}
	return name
}

// SupportedSIP003Plugin 判断名称规范后是否为内置支持的插件。
func SupportedSIP003Plugin(name string) bool {
	_, loaded := supportedSIP003Plugins[NormalizeSIP003Plugin(name)]
	return loaded
}

// SanitizeSIP003 规范化 Shadowsocks 出站的 SIP003 插件名，并跳过不支持的节点。
// 只修改内存中的文档，不写回 Catalog；plugin_opts 原样保留。
func SanitizeSIP003(document Document) (Document, SIP003Report) {
	var report SIP003Report
	if len(document.Outbounds) == 0 {
		return document, report
	}
	outbounds := make([]option.Outbound, 0, len(document.Outbounds))
	for index, outbound := range document.Outbounds {
		options, loaded := outbound.Options.(*option.ShadowsocksOutboundOptions)
		if !loaded || options == nil || strings.TrimSpace(options.Plugin) == "" {
			outbounds = append(outbounds, outbound)
			continue
		}
		original := options.Plugin
		normalized := NormalizeSIP003Plugin(original)
		if normalized != original {
			// 复制选项，避免调用方仍通过旧指针看到被改写后的插件名。
			copied := *options
			copied.Plugin = normalized
			outbound.Options = &copied
		}
		if !SupportedSIP003Plugin(normalized) {
			report.Dropped = append(report.Dropped, Diagnostic{
				Index:   index + 1,
				Source:  outbound.Tag,
				Code:    "node.plugin_unsupported",
				Message: fmt.Sprintf("不支持的 SIP003 插件 %q，已跳过节点", original),
			})
			continue
		}
		if normalized != original {
			report.Normalized = append(report.Normalized, outbound.Tag)
		}
		outbounds = append(outbounds, outbound)
	}
	document.Outbounds = outbounds
	return document, report
}

// FileNeedsSIP003Sanitize 判断 Provider 文件是否含需要规范或跳过的插件节点。
// 先用字面量快速排除没有 plugin 字段的常见 Provider，命中后才完整解析。
func FileNeedsSIP003Sanitize(ctx context.Context, path string) (bool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if !bytes.Contains(content, []byte(`"plugin"`)) {
		return false, nil
	}
	document, err := ParseDocument(ctx, content)
	if err != nil {
		return false, err
	}
	for _, outbound := range document.Outbounds {
		options, loaded := outbound.Options.(*option.ShadowsocksOutboundOptions)
		if !loaded || options == nil || strings.TrimSpace(options.Plugin) == "" {
			continue
		}
		normalized := NormalizeSIP003Plugin(options.Plugin)
		if normalized != options.Plugin || !SupportedSIP003Plugin(normalized) {
			return true, nil
		}
	}
	return false, nil
}
