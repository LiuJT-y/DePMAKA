package util

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
)


func GenerateSignature(SID string, pk *big.Int, privateKey *rsa.PrivateKey) ([]byte, error) {
    data := SID + pk.String()
    hash := sha256.Sum256([]byte(data))
    return rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, hash[:])
}
func Sign(message []byte, priv *rsa.PrivateKey) ([]byte, error) {
	rng := rand.Reader

	hashed := sha256.Sum256(message)

	signature, err := rsa.SignPKCS1v15(rng, priv, crypto.SHA256, hashed[:])

	return signature, err
}
func VerifySignature(SID string, pk *big.Int, signature []byte, publicKey *rsa.PublicKey) bool {
    data := SID + pk.String()
    hash := sha256.Sum256([]byte(data))
    return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], signature) == nil
}

func GetShortIdentity(address rsa.PublicKey) string {
	full_identity := address.N.String()
	return full_identity[len(full_identity)-5:]
}
