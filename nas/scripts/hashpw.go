// hashpw 为 NAS 配置生成 Basic Auth 的 bcrypt 哈希。
// 用法（在 nas/ 目录下）:
//
//	go run scripts/hashpw.go admin        # 交互输入密码
//	echo '密码' | go run scripts/hashpw.go admin   # 管道输入
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "用法: go run scripts/hashpw.go <用户名>")
		os.Exit(2)
	}

	fmt.Printf("请输入 %s 的密码: ", os.Args[1])
	var pw []byte
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		pw, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
	} else {
		var line string
		line, err = bufio.NewReader(os.Stdin).ReadString('\n')
		pw = []byte(strings.TrimSpace(line))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取密码失败:", err)
		os.Exit(1)
	}
	if len(pw) == 0 {
		fmt.Fprintln(os.Stderr, "密码不能为空")
		os.Exit(1)
	}

	hash, err := bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成哈希失败:", err)
		os.Exit(1)
	}
	fmt.Printf("\n# 将下面内容粘贴到 config.yaml 的 auth.users 下：\n  %s: %q\n", os.Args[1], string(hash))
}
