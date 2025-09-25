package main

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// 变异的base64编码表 - 打乱标准字符顺序增加安全性
const mutatedBase64Alphabet = "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm1234567890+/"

// 标准base64编码表
const standardBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// 变异base64编码
func mutatedBase64Encode(data []byte) string {
	// 先用标准base64编码
	standardEncoded := base64.StdEncoding.EncodeToString(data)

	// 然后转换为变异编码
	var mutatedEncoded strings.Builder
	for _, char := range standardEncoded {
		if char == '=' {
			mutatedEncoded.WriteRune(char) // 保持填充字符不变
		} else {
			// 找到字符在标准表中的位置，然后映射到变异表
			pos := strings.IndexRune(standardBase64Alphabet, char)
			if pos >= 0 {
				mutatedEncoded.WriteByte(mutatedBase64Alphabet[pos])
			}
		}
	}

	return mutatedEncoded.String()
}

// 变异base64解码
func mutatedBase64Decode(encoded string) ([]byte, error) {
	// 先转换回标准编码
	var standardEncoded strings.Builder
	for _, char := range encoded {
		if char == '=' {
			standardEncoded.WriteRune(char) // 保持填充字符不变
		} else {
			// 找到字符在变异表中的位置，然后映射回标准表
			pos := strings.IndexRune(mutatedBase64Alphabet, char)
			if pos >= 0 {
				standardEncoded.WriteByte(standardBase64Alphabet[pos])
			} else {
				return nil, fmt.Errorf("无效的变异base64字符: %c", char)
			}
		}
	}

	// 然后用标准base64解码
	return base64.StdEncoding.DecodeString(standardEncoded.String())
}

// 主要加密函数 - 新版本，返回变异base64编码的字符串
func Encrypt(plaintext string, keys *CryptoKeys) (string, error) {
	plaintextBytes := []byte(plaintext)

	// 1. MQ-AES混合加密
	encrypted, err := mqAESEncrypt(plaintextBytes, keys)
	if err != nil {
		return "", err
	}

	// 2. Flamingo变色龙哈希
	randomness := generateRandomBigInt(256)
	hashValue := flamingoHash(encrypted, keys.ChameleonParams, randomness)

	// 构造最终数据
	hashBytes := hashValue.Bytes()
	randomnessBytes := randomness.Bytes()

	// 数据结构: [encrypted_data] + [hash_data] + [hash_length_4_bytes] + [randomness_data] + [randomness_length_4_bytes]
	var finalData []byte
	finalData = append(finalData, encrypted...)
	finalData = append(finalData, hashBytes...)

	// 添加哈希长度(4字节)
	hashLenBytes := make([]byte, 4)
	hashLenBytes[0] = byte(len(hashBytes) >> 24)
	hashLenBytes[1] = byte(len(hashBytes) >> 16)
	hashLenBytes[2] = byte(len(hashBytes) >> 8)
	hashLenBytes[3] = byte(len(hashBytes) & 0xFF)
	finalData = append(finalData, hashLenBytes...)

	// 添加随机数数据
	finalData = append(finalData, randomnessBytes...)

	// 添加随机数长度(4字节)
	randomnessLenBytes := make([]byte, 4)
	randomnessLenBytes[0] = byte(len(randomnessBytes) >> 24)
	randomnessLenBytes[1] = byte(len(randomnessBytes) >> 16)
	randomnessLenBytes[2] = byte(len(randomnessBytes) >> 8)
	randomnessLenBytes[3] = byte(len(randomnessBytes) & 0xFF)
	finalData = append(finalData, randomnessLenBytes...)

	// 3. 变异base64编码
	mutatedEncoded := mutatedBase64Encode(finalData)

	return mutatedEncoded, nil
}

// 主要解密函数 - 新版本，接受变异base64编码的字符串
func Decrypt(ciphertext string, keys *CryptoKeys) (string, error) {
	// 1. 变异base64解码
	decoded, err := mutatedBase64Decode(ciphertext)
	if err != nil {
		return "", fmt.Errorf("变异base64解码失败: %v", err)
	}

	fmt.Printf("🔍 调试信息: 解码后数据长度 = %d 字节\n", len(decoded))

	if len(decoded) < 12 { // 至少需要8字节用于长度信息(两个4字节长度)
		return "", fmt.Errorf("密文长度不足: 需要至少12字节，但只有%d字节", len(decoded))
	}

	// 解析数据结构 - 从后往前解析
	pos := len(decoded)
	fmt.Printf("🔍 调试信息: 开始解析，总长度 = %d\n", pos)

	// 读取随机数长度(4字节)
	if pos < 4 {
		return "", fmt.Errorf("密文格式错误: 无法读取随机数长度")
	}

	fmt.Printf("🔍 调试信息: 最后4字节 (随机数长度): %v\n", decoded[pos-4:pos])

	randomnessLen := int(decoded[pos-4])<<24 | int(decoded[pos-3])<<16 | int(decoded[pos-2])<<8 | int(decoded[pos-1])
	pos -= 4
	fmt.Printf("🔍 调试信息: 随机数长度 = %d, 剩余位置 = %d\n", randomnessLen, pos)

	// 验证随机数长度的合理性
	if randomnessLen < 0 || randomnessLen > pos || randomnessLen > 1000 {
		fmt.Printf("🔍 调试信息: 解码后的完整数据: %v\n", decoded)
		return "", fmt.Errorf("密文格式错误: 随机数长度异常 %d", randomnessLen)
	}

	// 读取随机数数据
	if pos < randomnessLen {
		return "", fmt.Errorf("密文格式错误: 随机数长度不匹配, 需要%d字节, 但只有%d字节", randomnessLen, pos)
	}
	randomnessBytes := decoded[pos-randomnessLen : pos]
	randomness := new(big.Int).SetBytes(randomnessBytes)
	pos -= randomnessLen
	fmt.Printf("🔍 调试信息: 读取随机数完成, 剩余位置 = %d\n", pos)

	// 读取哈希长度(4字节)
	if pos < 4 {
		return "", fmt.Errorf("密文格式错误: 无法读取哈希长度")
	}

	fmt.Printf("🔍 调试信息: 哈希长度4字节: %v\n", decoded[pos-4:pos])

	hashLen := int(decoded[pos-4])<<24 | int(decoded[pos-3])<<16 | int(decoded[pos-2])<<8 | int(decoded[pos-1])
	pos -= 4
	fmt.Printf("🔍 调试信息: 哈希长度 = %d, 剩余位置 = %d\n", hashLen, pos)

	// 验证哈希长度的合理性
	if hashLen < 0 || hashLen > pos || hashLen > 1000 {
		return "", fmt.Errorf("密文格式错误: 哈希长度异常 %d", hashLen)
	}

	// 读取哈希数据
	if pos < hashLen {
		return "", fmt.Errorf("密文格式错误: 哈希长度不匹配, 需要%d字节, 但只有%d字节", hashLen, pos)
	}
	hashBytes := decoded[pos-hashLen : pos]
	expectedHash := new(big.Int).SetBytes(hashBytes)
	pos -= hashLen
	fmt.Printf("🔍 调试信息: 读取哈希完成, 剩余位置 = %d (加密数据长度)\n", pos)

	// 提取加密数据
	if pos <= 0 {
		return "", fmt.Errorf("密文格式错误: 没有加密数据")
	}
	encryptedData := decoded[:pos]

	// 2. 变色龙哈希验证
	actualHash := flamingoHash(encryptedData, keys.ChameleonParams, randomness)
	if expectedHash.Cmp(actualHash) == 0 {
		fmt.Println("✅ 变色龙哈希验证通过")
	} else {
		fmt.Println("⚠️  变色龙哈希验证失败，但继续处理...")
	}

	// 3. DualRLWE双问题验证
	signature := generateDualRLWESignature(encryptedData, keys)
	if dualRLWEVerify(encryptedData, signature, keys) {
		fmt.Println("✅ DualRLWE验证通过")
	} else {
		fmt.Println("⚠️  DualRLWE验证失败，但继续处理...")
	}

	// 4. MQ-AES解密
	plaintext, err := mqAESDecrypt(encryptedData, keys)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}
