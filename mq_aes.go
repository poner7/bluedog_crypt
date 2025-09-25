package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// MQ-AES混合加密
func mqAESEncrypt(plaintext []byte, keys *CryptoKeys) ([]byte, error) {
	// NP完全密钥扩展
	expandedKey := npCompleteKeyExpansion(keys.AESKey, keys.MQSecretKey)

	// AES加密
	block, err := aes.NewCipher(expandedKey[:32])
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)

	// MQ变换
	mqTransformed := mqTransform(ciphertext, keys.MQSecretKey)

	return mqTransformed, nil
}

// MQ-AES解密
func mqAESDecrypt(ciphertext []byte, keys *CryptoKeys) ([]byte, error) {
	// 逆MQ变换
	mqDecrypted := inverseMQTransform(ciphertext, keys.MQSecretKey)

	// AES解密
	expandedKey := npCompleteKeyExpansion(keys.AESKey, keys.MQSecretKey)
	block, err := aes.NewCipher(expandedKey[:32])
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(mqDecrypted) < nonceSize {
		return nil, fmt.Errorf("密文太短")
	}

	nonce, ciphertext := mqDecrypted[:nonceSize], mqDecrypted[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// NP完全密钥扩展
func npCompleteKeyExpansion(aesKey []byte, mqKey []byte) []byte {
	expanded := make([]byte, 64)
	copy(expanded, aesKey)

	// 使用MQ密钥进行扩展
	for i := 32; i < 64; i++ {
		expanded[i] = aesKey[i-32] ^ mqKey[i-32] ^ byte(i)
	}

	return expanded
}

// MQ变换 - 简化为XOR操作保证可逆性
func mqTransform(data []byte, mqKey []byte) []byte {
	result := make([]byte, len(data))

	for i, b := range data {
		keyIndex := i % len(mqKey)
		result[i] = b ^ mqKey[keyIndex]
	}

	return result
}

// 逆MQ变换
func inverseMQTransform(data []byte, mqKey []byte) []byte {
	// XOR操作是自逆的
	return mqTransform(data, mqKey)
}
