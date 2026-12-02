// Package web 内嵌前端静态资源，随二进制分发（Docker scratch 单文件镜像）。
package web

import "embed"

// FS 前端静态资源文件系统（index.html / app.js / style.css）。
//
//go:embed index.html app.js style.css
var FS embed.FS
