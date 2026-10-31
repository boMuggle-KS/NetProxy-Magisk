package catalog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	json "encoding/json/v2"

	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/provider"
)

const runtimeSanitizeManifestName = "provider-sanitize.json"

// RuntimeSanitizedGroup 记录一个分组在运行时被规范或跳过的节点。
type RuntimeSanitizedGroup struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Normalized []string              `json:"normalized,omitempty"`
	Dropped    []provider.Diagnostic `json:"dropped,omitempty"`
}

// RuntimeSanitizeManifest 是本次运行时 Provider 净化的持久记录。
type RuntimeSanitizeManifest struct {
	Groups []RuntimeSanitizedGroup `json:"groups"`
}

func runtimeProvidersDir(runtimeDir string) string {
	return filepath.Join(runtimeDir, "providers")
}

func runtimeSanitizeManifestPath(runtimeDir string) string {
	return filepath.Join(runtimeDir, runtimeSanitizeManifestName)
}

// ReadRuntimeSanitizeManifest 读取运行时净化记录；文件不存在时返回空记录。
func ReadRuntimeSanitizeManifest(runtimeDir string) (RuntimeSanitizeManifest, error) {
	content, err := os.ReadFile(runtimeSanitizeManifestPath(runtimeDir))
	if os.IsNotExist(err) {
		return RuntimeSanitizeManifest{Groups: []RuntimeSanitizedGroup{}}, nil
	}
	if err != nil {
		return RuntimeSanitizeManifest{}, err
	}
	var manifest RuntimeSanitizeManifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		return RuntimeSanitizeManifest{}, err
	}
	if manifest.Groups == nil {
		manifest.Groups = []RuntimeSanitizedGroup{}
	}
	return manifest, nil
}

// RuntimeGroupSanitized 判断分组在本次运行时是否使用了净化后的 Provider 副本。
func RuntimeGroupSanitized(runtimeDir, groupID string) (bool, error) {
	manifest, err := ReadRuntimeSanitizeManifest(runtimeDir)
	if err != nil {
		return false, err
	}
	for _, group := range manifest.Groups {
		if group.ID == groupID {
			return true, nil
		}
	}
	return false, nil
}

// prepareRuntimeProviders 在不改写 Catalog 的前提下，把含不支持 SIP003 插件的
// 分组投影为 runtime/providers/<group-id>.json 副本；全部节点被跳过的分组移出运行时。
// 每次调用都会重写 manifest，确保上一轮的分组不会残留。
func prepareRuntimeProviders(ctx context.Context, runtimeDir string, groups []*loadedGroup) ([]*loadedGroup, error) {
	manifest := RuntimeSanitizeManifest{Groups: []RuntimeSanitizedGroup{}}
	kept := make([]*loadedGroup, 0, len(groups))
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		needs, err := provider.FileNeedsSIP003Sanitize(ctx, group.ProviderPath)
		if err != nil {
			return nil, fmt.Errorf("读取分组 %s Provider: %w", group.Metadata.Name, err)
		}
		if !needs {
			kept = append(kept, group)
			continue
		}
		document, err := provider.Load(ctx, group.ProviderPath)
		if err != nil {
			return nil, fmt.Errorf("解析分组 %s Provider: %w", group.Metadata.Name, err)
		}
		document, report := provider.SanitizeSIP003(document)
		nodeCount := len(document.Outbounds) + len(document.Endpoints)
		if nodeCount == 0 {
			manifest.Groups = append(manifest.Groups, RuntimeSanitizedGroup{
				ID: group.ID, Name: group.Metadata.Name,
				Normalized: report.Normalized, Dropped: report.Dropped,
			})
			continue
		}
		copyPath := filepath.Join(runtimeProvidersDir(runtimeDir), group.ID+".json")
		if err := provider.SaveAtomic(ctx, copyPath, document); err != nil {
			return nil, fmt.Errorf("写入分组 %s 运行时 Provider: %w", group.Metadata.Name, err)
		}
		group.ProviderPath = copyPath
		group.Metadata.NodeCount = nodeCount
		group.hasNodes = true
		kept = append(kept, group)
		manifest.Groups = append(manifest.Groups, RuntimeSanitizedGroup{
			ID: group.ID, Name: group.Metadata.Name,
			Normalized: report.Normalized, Dropped: report.Dropped,
		})
	}
	if err := writeJSONAtomic(runtimeSanitizeManifestPath(runtimeDir), manifest); err != nil {
		return nil, fmt.Errorf("写入运行时净化记录: %w", err)
	}
	return kept, nil
}

// CleanupRuntimeProviders 删除运行时 Provider 副本与净化记录。
func CleanupRuntimeProviders(runtimeDir string) {
	_ = os.Remove(runtimeSanitizeManifestPath(runtimeDir))
	_ = os.RemoveAll(runtimeProvidersDir(runtimeDir))
}
