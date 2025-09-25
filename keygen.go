package main

import (
	"crypto/rand"
	"math/big"
)

// 生成密钥
func GenerateKeys() (*CryptoKeys, error) {
	keys := &CryptoKeys{}

	// 生成AES密钥
	keys.AESKey = make([]byte, 32) // AES-256
	if _, err := rand.Read(keys.AESKey); err != nil {
		return nil, err
	}

	// 生成MQ密钥 (简化为32字节)
	keys.MQSecretKey = make([]byte, 32)
	if _, err := rand.Read(keys.MQSecretKey); err != nil {
		return nil, err
	}

	// 生成变色龙哈希参数
	keys.ChameleonParams = generateChameleonParams()
	keys.ChameleonKey = generateRandomBigInt(256)

	// 生成DualRLWE参数
	keys.RLWEParams = DualRLWEParams{
		N:     256,
		Q:     big.NewInt(7681),
		Sigma: 3.2,
	}
	keys.RLWESecretKey = make([]*big.Int, keys.RLWEParams.N)
	for i := range keys.RLWESecretKey {
		keys.RLWESecretKey[i] = generateRandomBigInt(16)
	}

	return keys, nil
}

// 生成变色龙哈希参数
func generateChameleonParams() ChameleonHashParams {
	return ChameleonHashParams{
		P: big.NewInt(2147483647),
		Q: big.NewInt(1073741824),
		G: big.NewInt(2),
	}
}
