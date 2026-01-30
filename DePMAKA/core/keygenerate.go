package core

import (
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/suites"
)

type LTpublickey struct { //长期公钥参数
	Privatekey kyber.Scalar
	Publickey  kyber.Point
	Suite      suites.Suite
}

func (pk *LTpublickey) InitKey() {
	pk.Suite = edwards25519.NewBlakeSHA256Ed25519()
	pk.Privatekey = pk.Suite.Scalar().Pick(pk.Suite.RandomStream())
	pk.Publickey = pk.Suite.Point().Mul(pk.Privatekey, nil)
}

/*
func (pk *LTpublickey) initKey() {
	g := SelectP(2, 48)
	//选取一个大的素数,这里为了执行的快一些 ， 所以选定的比较小
	p := SelectP(48, 600)
	//随机定义一个私钥
	//priKey := rand.Intn(p)
	priKey := rand.Int63n(p)
	pk.G = g
	pk.X = priKey
}
func (pk *LTpublickey) Init_Key(p int64) {
	g := SelectP(2, 48)
	//随机定义一个私钥
	priKey := rand.Int63n(p)
	pk.G = g
	pk.X = priKey
}
func (pk *LTpublickey) GetG() *int64 {
	return &pk.G
}
func (pk *LTpublickey) GetX() *int64 {
	return &pk.X
}
func exGcd(a, b int) (c, d int) {
	if b == 0 {
		return 1, 0
	} else {
		c, d = exGcd(b, a%b)
		return d, c - (a/b)*d
	}
}
func pow(a, b, m int) int {
	res := 1
	a %= m
	for b != 0 {
		if (b & 1) == 1 {
			res = (res * a) % m
		}
		a = (a * a) % m
		b >>= 1
	}
	return res
}
func SelectP(min, max int64) int64 {
	suArr := make([]int64, 0)
	for i := min; i <= max; i++ {
		if IsSuShu(i) {
			suArr = append(suArr, i)
		}
	}
	return suArr[rand.Intn(len(suArr))]
}

func IsSuShu(num int64) bool {
	max := int64(math.Sqrt(float64(num)))
	var i int64
	for i = 2; i <= max; i++ {
		if num%i == 0 {
			return false
		}
	}
	return true
}
*/
