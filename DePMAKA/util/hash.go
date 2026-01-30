package util

import (
	"crypto/md5"
	"encoding/hex"
	"myProject/config"
	"crypto/sha256"
    "go.dedis.ch/kyber/v4"

	_ "myProject/config"

	"github.com/cnf/structhash"
	"github.com/rs/xid"
)


func HashStruct(suite kyber.Group, values ...[]byte) kyber.Scalar {
    h := sha256.New()
    for _, v := range values {
        h.Write(v)
    }
    digest := h.Sum(nil)
    return suite.Scalar().SetBytes(digest)
}


func Hash(c interface{}) string {
	hash, _ := structhash.Hash(c, 1)
	return hash[len(hash)-5:]
}

func HashBytes(c []byte) string {
	hash := md5.Sum(c)
	md5InString := hex.EncodeToString(hash[:])
	return md5InString[len(md5InString)-5:]
}

func HashBytes32(c [config.HashSize]byte) string {
	bytes := []byte(string(c[:]))
	return HashBytes(bytes)
}

func GetShortedUniqueId() string {
	id := xid.New().String()
	return HashBytes([]byte(id))
}
