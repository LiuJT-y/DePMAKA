package role

import (
	rand2 "crypto/rand"
	"crypto/rsa"
	"github.com/juju/loggo"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/protobuf"
	"log"
	"math/big"
	rand "math/rand"
	"myProject/core"
	"myProject/forwardshuffle"
	"myProject/util"
	"reflect"
	"time"
)

type User struct {
	chain core.Blockchain

	key     *rsa.PrivateKey
	Address rsa.PublicKey

	Oa      forwardshuffle.OperatorAgent
	groupUE RSID
}
type RSID struct {
	SetG []kyber.Point //假名-公钥
}

/*
 * CreateBoostUser to create the first user before boosting the chain
 */
func CreateBoostUser() *User {
	return createUser()
}
func InitUser(OAs []*User, num_OA int) {
	for i := 0; i < num_OA; i++ {
		if i == 0 {

			OAs[i].Oa.Is_first_OA = true
			OAs[i].Oa.Is_last_OA = false
		} else if i == num_OA-1 {
			OAs[i].Oa.Is_first_OA = false
			OAs[i].Oa.Is_last_OA = true
		} else {
			OAs[i].Oa.Is_first_OA = false
			OAs[i].Oa.Is_last_OA = false
		}
		OAs[i].Oa.Seri_number = i
		OAs[i].Oa.InitOA()

	}
}
func (user *User) CreateGroup(UEsBuffer []*PID) ([]byte, []byte) {
	var RD []byte
	var groupUE RSID
	for _, ue := range UEsBuffer {
		groupUE.SetG = append(groupUE.SetG, ue.Pk.Publickey)
	}
	i := len(UEsBuffer) / 5 //这里默认子群size为5
	for j := 0; j < i; j++ {
		rdi := byte(j)
		RD = append(RD, rdi)
	}
	bytegroup := user.ProtobufEncodePointList(groupUE)
	return bytegroup, RD
}
func (user *User) ProtobufEncodePointList(plist RSID) []byte {
	byteNym, err := protobuf.Encode(&plist)
	if err != nil { //只有首字母大写才能被序列化
		panic(err.Error())
	}
	return byteNym
}

func (user *User) ProtobufDecodePointList(bytes []byte) []kyber.Point {
	var aPoint kyber.Point
	var tPoint = reflect.TypeOf(&aPoint).Elem()
	suite := edwards25519.NewBlakeSHA256Ed25519()

	cons := protobuf.Constructors{
		tPoint: func() interface{} { return suite.Point() },
	}

	var msg RSID
	if err := protobuf.DecodeWithConstructors(bytes, &msg, cons); err != nil {
		log.Fatal(err)
	}
	return msg.SetG
}

func pointTobyte(key kyber.Point) []byte {
	arr := []byte(key.String())
	return arr
}
func (user *User) GenerateGroupKey(UEsBuffer []*PID, primeOrder *big.Int) (*big.Int, *big.Int, *big.Int, []*big.Int) {
	var uepriX []*big.Int //ue的私钥
	var alist []*big.Int  //g^x,用来生成公共密钥

	g := bytesToInt(pointTobyte(user.Oa.G))
	g.Mod(g, primeOrder)
	for i := 0; i < len(UEsBuffer); i++ {
		temp := new(big.Int)
		x := bytesToInt(scalarTobyte(UEsBuffer[i].Pk.Privatekey))
		uepriX = append(uepriX, x)
		x.Mod(x, primeOrder)
		value := temp.Exp(g, x, nil)
		alist = append(alist, value)

	}
	//	user.getLogger().Infof("private_key'length is %d\n", uepriX[0].BitLen())
	publick_Key, M, mlist := user.GenerateGroupPK(len(UEsBuffer), alist, primeOrder)
	return publick_Key, M, g, mlist

}

/*
 * RegisterBoostUser used to register the boost user after initialize the blockchain
 */

/*
	func (user *User) RegisterBoostUser(chain core.Blockchain) {
		user.chain = chain

		utxoMap := make(map[core.UTXO]bool)
		chain.RegisterUser(user.Address, utxoMap)
		user.getLogger().Debugf("Register boost user %v\n", user.GetShortIdentity())

}
*/
func CreateUser(chain core.Blockchain) *User {
	user := createUser()
	user.chain = chain

	//utxoMap := make(map[core.UTXO]bool)
	//chain.RegisterUser(user.Address, utxoMap)

	return user
}

func createUser() *User {
	var user User

	account, err := rsa.GenerateKey(rand2.Reader, 1024)
	if err != nil {
		user.getLogger().Errorf("Cannot create account: %s\n", err)
		return nil
	}

	user.Address = account.PublicKey
	user.key = account

	user.getLogger().Debugf("Created a user at %v\n", user.GetShortIdentity())
	return &user
}

/*
func (user *User) Balance() uint64 {
	return user.chain.BalanceOf(&user.Address)
}

func (user *User) SendTo(receipt *User, amount uint64, fee uint64) {
	tran, err := user.chain.TransferCoin(&user.Address, &receipt.Address, amount, fee)
	if err != nil {
		user.getLogger().Errorf("Failed to create transaction: %v\n", err)
		return
	}

	tran.SignTransaction([]*rsa.PrivateKey{user.GetPrivateKey()})

	user.getLogger().Debugf("%s\n", tran.Print())
	user.chain.AcceptBroadcastedTransaction(tran)
	user.getLogger().Infof("User %v sends %d coins to user %v\n", user.GetShortIdentity(), amount, receipt.GetShortIdentity())
}
*/

/*
 *  BroadcastTransaction broadcasts the transaction to all miners
 *  TODO: The broadcast should be based on msg in real world
 */
/*
func (user *User) BroadcastTransaction(tran *core.Transaction) {
	user.chain.AcceptBroadcastedTransaction(tran)
}
*/

func (user *User) GetShortIdentity() string {
	return util.GetShortIdentity(user.Address)
}

func (user *User) GetPrivateKey() *rsa.PrivateKey {
	return user.key
}

func (user *User) getLogger() loggo.Logger {
	return util.GetUserLogger(user.GetShortIdentity())
}

func (user *User) EncodeParam(nym []kyber.Point) []byte {
	var list forwardshuffle.PointList
	list.Points = nym
	return forwardshuffle.ProtobufEncodePointList(list)
}
func (user *User) GetChain() *core.Blockchain {
	return &user.chain
}
func Isequal(n *big.Int, com []*big.Int) bool {
	for _, mi := range com {
		if mi.Cmp(n) == 0 || gcd(mi.Int64(), n.Int64()) != true {
			return true
		}
	}
	return false
}

// MillerRabbin 素性检验
func MillerRabbin(a *big.Int) bool {

	p := new(big.Int).Set(a)

	rand.Seed(time.Now().UnixNano())
	//进行1000次检验
	for i := 1; i < 100; i++ {
		//判断失败则退出
		n := rand.Int63()
		if new(big.Int).SetInt64(n).Cmp(p) == 1 {
			if p.Int64()-1 > 0 {
				n = rand.Int63n(p.Int64()-1) + 1
			}
		}
		if !fmod(p, n) {
			return false
		}
	}
	return true
}

// 如果a是素数，则(p ^ (a - 1)) % a恒等于1

func fmod(a *big.Int, p int64) bool {
	one, _ := new(big.Int).SetString("1", 10)
	a_ := new(big.Int).Sub(a, one)
	result := new(big.Int).Exp(new(big.Int).SetInt64(p), a_, a)
	if result.String() != "1" {
		return false //此时出错 返回false 结果必须要为1
	}
	return true
}

//用于提供长度为n的数，用于提取大素数

/*
	func gcd_prime(a, b *big.Int) *big.Int {
		if a.Cmp(b) == -1 {
			return gcd_prime(b, a)
		}
		if a.Mod(a, b).Cmp(big.NewInt(0)) == 0 {
			return b
		} else {
			return gcd_prime(b, a.Mod(a, b))
		}

}
*/
func GenerateBigRange(n int64) *big.Int {
	length := new(big.Int).SetInt64(n)
	re, _ := new(big.Int).SetString("10", 10)
	re.Exp(re, length, nil)
	return re
}

/*
用于生成大素数
*/
func GenerateBigPrimeP(n int64) *big.Int {
	numRange := GenerateBigRange(n)
	ran := rand.New(rand.NewSource(time.Now().UnixNano())) //创建的时候需要初始化其中一个值 用于生成随机数
	ran.Seed(time.Now().UnixNano())

	p := new(big.Int).Rand(ran, numRange)
	for !MillerRabbin(p) {
		p.Rand(ran, numRange) //更新p
	}

	return p
}

func (user *User) GenerateRDnumber(n int, p *big.Int) []*big.Int { //生成的素数必须大于2^阶,n为数组个数
	var com []*big.Int
	var i int = 0
	for i < n {
		m := GenerateBigPrimeP(int64(p.BitLen()))
		if (m.Cmp(p) == 1) && !Isequal(m, com) {

			com = append(com, m)
			i++
		}

	}
	return com
}
func Get_Mi(mList []*big.Int, M *big.Int) []*big.Int {
	var M_List []*big.Int

	for _, mi := range mList {
		var temp *big.Int
		temp = new(big.Int)
		if mi != big.NewInt(0) {
			M_List = append(M_List, temp.Div(M, mi))
		}
	}
	return M_List

}
func Get_ei_list(M_list []*big.Int, m_list []*big.Int) []*big.Int {
	var ei_list []*big.Int

	for i, _ := range M_list {
		a, _, _ := Get_ei(M_list[i], m_list[i])
		ei_list = append(ei_list, a)
	}
	return ei_list
}
func Get_ei(a *big.Int, b *big.Int) (*big.Int, *big.Int, *big.Int) {
	var x, y, q *big.Int
	var temp, temp2, temp3, temp4 *big.Int
	if b.Int64() == 0 {
		x = big.NewInt(1)
		y = big.NewInt(0)
		q = a
		return x, y, q
	}
	temp = new(big.Int)
	temp2 = new(big.Int)
	temp3 = new(big.Int)
	temp4 = new(big.Int)

	m, n, c := Get_ei(b, temp.Mod(a, b))
	x = m
	y = n
	q = c
	value := x
	x = y
	if b.Cmp(big.NewInt(0)) != 0 {
		temp4.Mul(temp3.Div(a, b), y)
	}
	y = temp2.Sub(value, temp4)
	return x, y, q

}

func crt(alist []*big.Int, mlist []*big.Int, n int) (*big.Int, *big.Int) { //中国剩余定理
	var x, M, finalM *big.Int
	M = new(big.Int)
	M = big.NewInt(1)
	finalM = new(big.Int)
	for _, mi := range mlist {
		M.Mul(M, mi)
	}
	finalM = M
	Mi_list := Get_Mi(mlist, M)
	Mi_inverse := Get_ei_list(Mi_list, mlist)
	x = big.NewInt(0)
	for i, _ := range alist {
		temp := new(big.Int)
		temp.Mul(Mi_list[i], Mi_inverse[i])
		temp.Mul(temp, alist[i])
		x = x.Add(x, temp)
		if M != big.NewInt(0) {
			x = x.Mod(x, M)
		}
	}
	return x, finalM
}

func (user *User) GenerateGroupPK(n int, alist []*big.Int, p *big.Int) (*big.Int, *big.Int, []*big.Int) { //用户个数
	mlist := user.GenerateRDnumber(n, p)
	user.getLogger().Infof("com: %d\n", mlist)
	x, M := crt(alist, mlist, n)
	return x, M, mlist

}
