package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/NetProxy-Project/NetProxy/src/netproxyd/internal/provider"
)

// RuntimeSanitizedGroup 记录一个分组在运行时投影中被规范化或跳过的节点。
type RuntimeSanitizedGroup struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Normalized []string              `json:"normalized,omitempty"`
	Dropped    []provider.Diagnostic `json:"dropped,omitempty"`
}

// RuntimeSanitizeReport 汇总本次运行时投影的 SIP003 净化结果。
type RuntimeSanitizeReport struct {
	Groups []RuntimeSanitizedGroup `json:"groups"`
}

func runtimeProvidersDir(runtimeDir string) string {
	return filepath.Join(runtimeDir, "providers")
}

// writeRuntimeProviderCopy 把净化后的 Provider 写入运行时目录。
// 文件名包含内容摘要，避免覆盖仍被旧 runtime/config.json 引用的副本，
// 使配置事务回滚后旧核心配置仍能读到原本的净化 Provider。
func writeRuntimeProviderCopy(ctx context.Context, runtimeDir, groupID string, document provider.Document) (string, error) {
	content, err := provider.Marshal(ctx, document)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(content)
	name := groupID + "-" + hex.EncodeToString(digest[:8]) + ".json"
	path := filepath.Join(runtimeProvidersDir(runtimeDir), name)
	if err := provider.WriteAtomic(path, content, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// CleanupRuntimeProviders 删除运行时 Provider 净化副本目录。
func CleanupRuntimeProviders(runtimeDir string) error {
	return os.RemoveAll(runtimeProvidersDir(runtimeDir))
}
