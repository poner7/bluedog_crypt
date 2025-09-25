package main

import (
	"crypto/sha256"
	"math/big"
)

// Flamingo变色龙哈希
func flamingoHash(data []byte, params ChameleonHashParams, randomness *big.Int) *big.Int {
	hasher := sha256.New()
	hasher.Write(data)
	messageHash := hasher.Sum(nil)

	m := new(big.Int).SetBytes(messageHash)

	// 变色龙哈希计算: H = g^m * y^r mod p
	gm := new(big.Int).Exp(params.G, m, params.P)
	yr := new(big.Int).Exp(params.G, randomness, params.P)

	result := new(big.Int).Mul(gm, yr)
	result.Mod(result, params.P)

	return result
}
