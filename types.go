package main

import "math/big"

// 变色龙哈希参数
type ChameleonHashParams struct {
	P *big.Int // 大素数
	Q *big.Int // 子群阶
	G *big.Int // 生成元
}

// DualRLWE参数
type DualRLWEParams struct {
	N     int      // 多项式维数
	Q     *big.Int // 模数
	Sigma float64  // 高斯噪声标准差
}

// 密钥结构
type CryptoKeys struct {
	MQSecretKey     []byte     // 简化的MQ密钥
	AESKey          []byte     // AES密钥
	ChameleonKey    *big.Int   // 变色龙哈希私钥
	RLWESecretKey   []*big.Int // RLWE密钥
	ChameleonParams ChameleonHashParams
	RLWEParams      DualRLWEParams
}
