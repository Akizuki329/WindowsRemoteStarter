// Package secure 提供敏感内存清零工具。
package secure

// WipeBytes 清零字节切片（最佳努力，防止敏感数据残留）。
func WipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
