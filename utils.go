package main

import (
	"crypto/rand"
	"math/big"
)

// 生成随机大整数
func generateRandomBigInt(bits int) *big.Int {
	maxVal := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	n, _ := rand.Int(rand.Reader, maxVal)
	return n
}

// 辅助函数: min
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
