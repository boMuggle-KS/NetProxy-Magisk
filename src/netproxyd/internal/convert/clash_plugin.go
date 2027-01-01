package convert

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// normalizeClashSIP003Aliases 把 Clash 里的插件写法改成解析器识别的名称。
// providerparser 只对 plugin: obfs 映射 plugin-opts 的 mode/host，
// 直接改成 obfs-local 或保留别名都会丢掉 obfs-host，必须走它的 obfs 分支。
// 解析或回写失败时保留原文，后续 SanitizeSIP003 仍会规范化插件名并跳过不支持的节点。
func normalizeClashSIP003Aliases(content string) string {
	lower := strings.ToLower(content)
	if !strings.Contains(lower, "obfs") && !strings.Contains(lower, "v2ray-plugin") {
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
				if plugin.Kind != yaml.ScalarNode {
					continue
				}
				// Clash 解析器只认识小写 obfs 与 v2ray-plugin 两种输入名称。
				var target string
				switch strings.ToLower(strings.TrimSpace(plugin.Value)) {
				case "simple-obfs", "obfs", "obfs-local":
					target = "obfs"
				case "v2ray-plugin":
					target = "v2ray-plugin"
				default:
					continue
				}
				if plugin.Value != target {
					plugin.Value = target
					changed = true
				}
			}
		}
	}
	return changed
}
