// Package version 暴露 NAS 服务的构建版本。
//
// 完整版本号形如 V1.3-20f3c58：发布版本（仓库根目录 __version__ 文件）+ 构建时的
// git 短哈希。两个变量由 Dockerfile 通过 -ldflags "-X ..." 注入；本地 go run 时为 dev。
package version

import "strings"

var (
	// Release 发布版本（如 V1.3），来自仓库根目录的 __version__。
	Release = "dev"
	// Commit 构建时的 git 短哈希；无法获得时为空。
	Commit = ""
)

// String 返回完整版本号：Release 与 Commit 用 "-" 连接；Commit 为空时只返回 Release。
func String() string {
	if Commit == "" {
		return Release
	}
	return Release + "-" + Commit
}

// ReleaseOf 从完整版本号中取出发布版本（去掉 "-短哈希" 后缀）。
// 升级判定只比较发布版本：同一发布版本从不同提交构建的 NAS 与 Windows 端视为一致。
func ReleaseOf(full string) string {
	if i := strings.IndexByte(full, '-'); i >= 0 {
		return full[:i]
	}
	return full
}
