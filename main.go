package main

import (
	"fmt"
)

func main() {
	fmt.Println("=== 大黄狗混合加密系统 ===")

	// 生成密钥
	fmt.Println("\n正在生成密钥...")
	keys, err := GenerateKeys()
	if err != nil {
		fmt.Printf("密钥生成失败: %v\n", err)
		return
	}
	fmt.Println("✅ 密钥生成成功！")

	// 测试加密
	plaintext := "Hello World!"
	fmt.Printf("原始明文: %s\n", plaintext)

	fmt.Println("\n🔐 开始加密流程:")

	encrypted, err := Encrypt(plaintext, keys)
	if err != nil {
		fmt.Printf("加密失败: %v\n", err)
		return
	}

	// 显示加密结果的完整信息
	fmt.Printf("加密结果长度: %d 字符\n", len(encrypted))
	fmt.Println("加密结果: ", encrypted)

	// 测试解密
	fmt.Println("\n🔓 开始解密流程:")

	decrypted, err := Decrypt(encrypted, keys)
	if err != nil {
		fmt.Printf("解密失败: %v\n", err)
		return
	}

	fmt.Printf("解密结果: %s\n", decrypted)

	// 验证结果
	if plaintext == decrypted {
		fmt.Println("\n🎉 加密解密测试成功！")
	} else {
		fmt.Println("\n❌ 加密解密测试失败！")
	}

	// 程序结束
	fmt.Println("\n程序执行完成！")
}
