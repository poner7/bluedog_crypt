package main

import "strings"

// DNA碱基编码 - 修复版本确保完全可逆
func dnaEncode(data []byte) string {
	bases := []string{"A", "T", "G", "C"}
	var result strings.Builder

	for _, b := range data {
		// 从低位到高位编码，每2位对应一个碱基
		for i := 0; i < 4; i++ {
			baseIndex := (b >> (i * 2)) & 0x03
			result.WriteString(bases[baseIndex])
		}
	}

	return result.String()
}

// DNA碱基解码 - 修复版本确保完全可逆
func dnaDecode(dnaStr string) []byte {
	baseMap := map[rune]byte{'A': 0, 'T': 1, 'G': 2, 'C': 3}

	// 确保DNA字符串长度是4的倍数
	if len(dnaStr)%4 != 0 {
		return nil
	}

	result := make([]byte, len(dnaStr)/4)

	for i := 0; i < len(result); i++ {
		var b byte
		// 从低位到高位解码，与编码保持一致
		for j := 0; j < 4; j++ {
			idx := i*4 + j
			if idx < len(dnaStr) {
				base := rune(dnaStr[idx])
				if val, ok := baseMap[base]; ok {
					b |= val << (j * 2)
				}
			}
		}
		result[i] = b
	}

	return result
}
