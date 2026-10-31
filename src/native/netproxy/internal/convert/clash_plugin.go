package convert

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// normalizeClashSIP003Aliases 把 Clash 里的 simple-obfs 改成 obfs。
// providerparser 只对 plugin: obfs 映射 plugin-opts 的 mode/host，
// 直接改成 obfs-local 会丢掉 obfs-host，必须走它的 obfs 分支。
// 解析或回写失败时保留原文，后续 SanitizeSIP003 仍会规范化插件名。
func normalizeClashSIP003Aliases(content string) string {
	if !strings.Contains(content, "simple-obfs") {
		return content
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil {
		return content
	}
	if !rewriteClashPluginAliases(&document) {
		return content
	}
	normalized, err := yaml.Marshal(&document)
	if err != nil {
		return content
	}
	return string(normalized)
}

func rewriteClashPluginAliases(document *yaml.Node) bool {
	root := document
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return false
		}
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != "proxies" {
			continue
		}
		proxies := root.Content[index+1]
		if proxies.Kind != yaml.SequenceNode {
			continue
		}
		for _, proxy := range proxies.Content {
			if proxy.Kind != yaml.MappingNode {
				continue
			}
			for field := 0; field+1 < len(proxy.Content); field += 2 {
				if proxy.Content[field].Value != "plugin" {
					continue
				}
				plugin := proxy.Content[field+1]
				if plugin.Kind == yaml.ScalarNode && strings.EqualFold(plugin.Value, "simple-obfs") {
					plugin.Value = "obfs"
					changed = true
				}
			}
		}
	}
	return changed
}
