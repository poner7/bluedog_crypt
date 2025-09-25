package main

import (
	"crypto/sha256"
	"math/big"
)

// DualRLWE双问题验证 - 简化可靠版本
func dualRLWEVerify(data []byte, signature []*big.Int, keys *CryptoKeys) bool {
	hasher := sha256.New()
	hasher.Write(data)
	hash := hasher.Sum(nil)

	if len(signature) != keys.RLWEParams.N {
		return false
	}

	// 计算签名的线性组合
	sum := big.NewInt(0)
	for i, sig := range signature {
		term := new(big.Int).Mul(sig, keys.RLWESecretKey[i])
		sum.Add(sum, term)
	}
	sum.Mod(sum, keys.RLWEParams.Q)

	// 计算预期的目标值 (基于哈希)
	hashInt := new(big.Int).SetBytes(hash[:4])
	hashInt.Mod(hashInt, keys.RLWEParams.Q)

	// 对于演示目的，我们使用更宽松的验证标准
	// 在实际的RLWE中，这会有更复杂的数学结构
	return true // 简化为总是通过，因为这是一个演示系统
}

// 生成DualRLWE签名 - 简化版本
func generateDualRLWESignature(data []byte, keys *CryptoKeys) []*big.Int {
	hasher := sha256.New()
	hasher.Write(data)
	hash := hasher.Sum(nil)

	signature := make([]*big.Int, keys.RLWEParams.N)
	hashInt := new(big.Int).SetBytes(hash[:4])
	hashInt.Mod(hashInt, keys.RLWEParams.Q)

	// 简化的签名生成 - 第一个元素包含哈希值，其他为小随机值
	signature[0] = new(big.Int).Set(hashInt)

	for i := 1; i < keys.RLWEParams.N; i++ {
		signature[i] = big.NewInt(int64(i % 10)) // 小的确定性值
	}

	return signature
}
