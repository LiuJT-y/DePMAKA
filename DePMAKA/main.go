package main

import (
	_ "bufio"
	_ "bytes"
	_ "crypto/cipher"
	_ "crypto/rsa"
	_ "encoding/csv"
	_ "encoding/hex"
	"fmt"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"log"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"time"

	"go.dedis.ch/kyber/v4/suites"
	"go.dedis.ch/kyber/v4/xof/blake2xb"
	"math/big"
	_ "math/rand"
	_ "myProject/config"
	"myProject/core"
	"myProject/forwardshuffle"
	_ "myProject/forwardshuffle"
	"myProject/role"
	"myProject/util"
)

var chain core.Blockchain
var OAs []*role.User         //运营商代理
var UEsBuffer []*role.PID    //用户
var miner *role.Miner        //矿工
var sp *role.Serviceprovider //服务提供商

const num_UE int = 5
const num_OA int = 3

const ExpiryTime = 30

func boostNetwork() {
	// 1. create the initial user of blockchain
	firstUser := role.CreateBoostUser()

	// 2. boost the blockchain with initial user
	diff := core.CreateMADifficulty(10000, 0.8, 16)
	chain = core.InitializeBlockchainWithDiff(&firstUser.Address, diff)
}



func boostVehicles() {
	// create 10 car
	for i := 0; i < num_OA; i++ {
		vehicle := role.CreateVehicle(chain)
		OAs = append(OAs, vehicle)
		util.GetMainLogger().Infof("Vehicle %v created\n", vehicle.GetShortIdentity())
	}
}

/*
func startTrading() {
	s1 := rand.NewSource(time.Now().UnixNano())
	r1 := rand.New(s1)

	block := miner.GetBlockChain().GetLatestBlock()
	var usage [OACount + 1]int // miner is the last one
	for i := 0; i <= OACount; i++ {
		usage[OACount] = 0
	}

	var from, to int
	for i := 0; true; i++ {
		from = r1.Intn(OACount)
		if from < OACount/2 {
			to = OACount/2 + r1.Intn(OACount/2)
		} else {
			to = r1.Intn(OACount / 2)
		}

		//if block.GetBlockHash() != chain.GetLatestBlock().GetBlockHash() {
		if util.Hash(*block) != util.Hash(miner.GetBlockChain().GetLatestBlock()) {
			util.GetMainLogger().Infof("Chain confirmed a new block. Clean the usage\n")

			block = miner.GetBlockChain().GetLatestBlock()
		}

		if block != nil {
			time.Sleep(500 * time.Millisecond)
		}

		amount := r1.Intn(config.MinerRewardBase / 1000)
		fee := r1.Intn(10)
		if couldUserPostTransaction(miner.Address) && int(miner.GetBlockChain().BalanceOf(&miner.Address)) > amount {
			miner.SendTo(OAs[to], uint64(amount), uint64(fee))
			time.Sleep(1 * time.Second)
		}

		amount = r1.Intn(config.MinerRewardBase / 1000)
		fee = r1.Intn(OACount)
		if couldUserPostTransaction(OAs[from].Address) && int(miner.GetBlockChain().BalanceOf(&OAs[from].Address)) > amount {
			OAs[from].SendTo(OAs[to], uint64(amount), uint64(fee))
			time.Sleep(1 * time.Second)
		}
	}
}
*/

/*
	func initializeOneMinerAndStartMining() {
		miner = role.CreateMiner(chain)
		miner.StartMining()
	}
*/
func initializeMinerAndStartMining(user role.User) *role.Miner {
	miner := role.CreateMiner_OA(user)
	return miner
}

/*
// TODO this implementation doesn't support multiple transactions from same user.
func couldUserPostTransaction(sender rsa.PublicKey) bool {
	for _, tran := range miner.GetBlockChain().TransactionPool {
		if tran.Sender == sender {
			return false
		}
	}
	return true
}
*/

/*
 * This function is to simulate the blochchain workflow
 */
/*
func runSimulator() {
	// 1. boost the blochchain
	util.GetMainLogger().Infof("Start to boost blockchain \n")
	boostNetwork()
	util.GetMainLogger().Infof("Finished boosting blockchain \n")

	// 3. initialize a miner to mine the trasaction and generate block
	util.GetMainLogger().Infof("Start to boost miner \n")
	//go initializeOneMinerAndStartMining()

	//time.Sleep(10 * time.Second)

	// 2. boost users
	//util.GetMainLogger().Infof("Start to boost users \n")
	boostUsers()
	//util.GetMainLogger().Infof("Finished boosting users \n")

	// 3. print status
	go printStatus()

	// 4. use miner to vest coins to user. Like user buy coins from exchange

	//time.Sleep(10 * time.Second)
	// 5. initialize a few users for generating random transactions
	util.GetMainLogger().Infof("Start to boost trading \n")
	go startTrading()

	for {
		time.Sleep(10 * time.Second)
	}
}
*/

func initUEsBuffer() []*role.PID {
	var UEs []*role.PID
	suite := edwards25519.NewBlakeSHA256Ed25519WithRand(blake2xb.New(nil))
	for j := 0; j < num_UE; j++ {
		pid := role.InitUE(suite, chain)
		UEs = append(UEs, pid)
	}
	return UEs
}
func initUEsBuffer2() *role.PID {

	suite := edwards25519.NewBlakeSHA256Ed25519WithRand(blake2xb.New(nil))

	pid := role.InitUE(suite, chain) //假名

	return pid
}

/*
	func adduser() []*role.PID {
		var UEsBuffer []*role.PID
		suite := edwards25519.NewBlakeSHA256Ed25519WithRand(blake2xb.New(nil))
		//for j := 0; j < 5; j++ {
		var pid role.PID
		a := suite.Scalar().Pick(suite.RandomStream()) //privatekey
		A := suite.Point().Mul(a, nil)                 //publickey
		pid.Pk.Suite = suite
		pid.Pk.Privatekey = a
		pid.Pk.Publickey = A
		pid.ET = ExpiryTime
		UEsBuffer = append(UEsBuffer, &pid)
		//}
		return UEsBuffer
	}
*/
func upgrateChain() {
	for i := 0; i < num_OA; i++ {
		*OAs[i].GetChain() = chain
	}
	sp.Chain = chain
	for _, ue := range UEsBuffer {
		ue.Chain = chain
	}
}

/*
第一步，生成用户，目前用户仅需提供假名，故暂时还是以数组表示
第二步，生成一个不投入使用的OA去初始化区块链
第三步，生成OA，对OA初始化，链接到区块链，再执行前向洗牌生成假名，由最后一个OA作为矿工进行挖矿，将假名生成区块，发送到区块链
第四步，用户通过初始用户访问区块链，获取自己的假名进行更新。
注：目前暂不考虑密钥更新的情况，暂不考虑用户请求。
*/

func handReverseShuffle(n int) {
	var net forwardshuffle.MsgData
	var sui suites.Suite
	sui = OAs[n-1].Oa.Suite
	for i := n - 1; i >= 0; i-- {

		net = OAs[i].Oa.ReverseShufflingOA(sui) //这一步执行洗牌操作

		if OAs[i].Oa.Is_first_OA == false {
			OAs[i-1].Oa.Pm = net
			sui = OAs[i].Oa.Suite
		}
	}
}
func handforwardShuffle() {
	var net forwardshuffle.MsgData
	var sui suites.Suite
	sui = OAs[0].Oa.Suite
	for i, user := range OAs {

		net = OAs[i].Oa.ForwardShufflingOA(sui) //这一步执行洗牌操作

		if user.Oa.Is_last_OA == false {
			OAs[i+1].Oa.Pm = net
			sui = OAs[i].Oa.Suite
		}

	}

}
func handSyncUE(UEs []*role.PID, byteG []byte) {
	for _, ue := range UEs {
		g := ue.Pk.Suite.Point()
		g.UnmarshalBinary(byteG) //byteG=gm
		ue.Pk.Publickey = ue.Pk.Suite.Point().Mul(ue.Pk.Privatekey, g)//计算假名
	}
}
func printUE() {
	fmt.Println("[")
	for _, ue := range UEsBuffer {
		fmt.Println(ue.Pk.Publickey)
	}
	fmt.Println("]\n")
}

/*
func ReceiceContent(UEs []*role.PID, sp role.Serviceprovider, X anon.Set, pm map[string]interface{}) {
	for i, ue := range UEs {
		ue.DecryptPM(sp, X, pm, i)
	}
}

*/

func MiningAndUpgrateChain(bytegroup []byte) {
	chain = miner.HandMining(bytegroup)
	upgrateChain()
}
func HandShuffle(UEs []*role.PID, OAs []*role.User) { //洗牌操作，进行假名生成和假名更新
	var pk []kyber.Point
	for _, temp := range UEs {
		pk = append(pk, temp.Pk.Publickey)
	}

	for i, _ := range OAs {
		pk = OAs[i].Oa.HandleUERegisterOA(pk)
	}
	OAs[num_OA-1].Oa.UEsBuffer = pk

	//for i := 0; i < 1000; i++ {
	handReverseShuffle(num_OA)
	//}

	//for i := 0; i < 1000; i++ {
	handforwardShuffle()
	//}

}

/*
func BoostUserEquipment() []*role.PID {
	var newuser []*role.PID
	newuser = initUEsBuffer()
	//HandShuffle(newuser, OAs)
	//handSyncUE(newuser, OAs[2].Oa.GenerateByteG())
	util.GetMainLogger().Infof("Finished boosting newuserequipments\n")
	return newuser
}

*/

func AddUserEquipment(newuser *role.PID) (*big.Int, *big.Int, *big.Int, []*big.Int) {
	/*
		err := sp.CheckExpiryTime(newuser) //检查服务的有效时间
		if err != nil {
			util.GetMainLogger().Errorf("Failed to agree the expirytime:%s\n", err)
			os.Exit(1)
		}

	*/
	//for _, ue := range newuser {
	UEsBuffer = append(UEsBuffer, newuser)
	//}
	util.GetMainLogger().Infof("New users have been added\n")

	util.GetMainLogger().Infof("forwardshuffle is start\n")
	HandShuffle(UEsBuffer, OAs)
	util.GetMainLogger().Infof("forwardshuffle is done\n")

	chain = miner.HandMining(OAs[2].Oa.GenerateByteG())
	upgrateChain()
	handSyncUE(UEsBuffer, OAs[2].GetChain().GetLatestBlock().GetLastTransaction().Outputs.Bytescript)

	util.GetMainLogger().Infof("OA upgrate blockchain and groupkey\n")
	bytegroup, RD := OAs[2].CreateGroup(UEsBuffer)
	MiningAndUpgrateChain(bytegroup)
	MiningAndUpgrateChain(RD)
	sp.GetGroupInformation(sp.Chain.GetLatestBlock().GetLastTransaction().Outputs.Bytescript)
	GiveUEsid(sp.SID)
	//OA进行公共加密密钥的计算
	publickKey, M1, g1, mlist1 := OAs[2].GenerateGroupKey(UEsBuffer, primeOrder)
	util.GetMainLogger().Infof("The new groupkey is %v\n", publickKey)
	return publickKey, M1, g1, mlist1

}

func HandAddUser() (*big.Int, *big.Int, *big.Int, []*big.Int) { //添加新用户
	//新用户加群
	newusers := initUEsBuffer2()
	newpubkey, newM, newG, newmlist := AddUserEquipment(newusers)
	return newpubkey, newM, newG, newmlist

}
func DeleteUser(user *role.PID) (*big.Int, *big.Int, *big.Int, []*big.Int) {
	for i, ue := range UEsBuffer {
		if ue == user {
			UEsBuffer = append(UEsBuffer[:i], UEsBuffer[i+1:]...)
		}
	}
	util.GetMainLogger().Infof("The user has been deleted\n")
	bytegroup, _ := OAs[2].CreateGroup(UEsBuffer)
	MiningAndUpgrateChain(bytegroup)
	publickKey, M1, g1, mlist1 := OAs[2].GenerateGroupKey(UEsBuffer, primeOrder)
	util.GetMainLogger().Infof("The new groupkey is %v\n", publickKey)
	return publickKey, M1, g1, mlist1
}

/*
func pointTobyte(key kyber.Point) []byte {
	arr := []byte(key.String())
	return arr
}
func scalarTobyte(key kyber.Scalar) []byte {
	arr := []byte(key.String())
	return arr
}
func bytesToInt(b []byte) *big.Int {
	bytesBuffer := bytes.NewBuffer(b)

	var x int64
	binary.Read(bytesBuffer, binary.BigEndian, &x)
	//fmt.Print(x)
	num := big.NewInt(x)
	return num
}

*/

var primeOrder, _ = new(big.Int).SetString("2095555461858273115565518422867292903701989730883", 10)

/*
func IsPrimeII(n *big.Int) bool {
	//偶数一定不是素数
	temp := new(big.Int)
	temp.Mod(n, big.NewInt(int64(2)))
	if temp.Int64() == 0 && n.Cmp(big.NewInt(int64(2))) == 1 {
		return false
	}
	//从2遍历到n的方根，看看是否有因子
	temp2 := new(big.Int)
	for i := 2; i <= int(temp2.Sqrt(n).Int64()); i++ {
		temp2.Mod(n, big.NewInt(int64(i)))
		if temp2.Int64() == 0 {
			return false
		}
	}

	return true
}

*/

func ReceiveContent(UEs []*role.PID, p *big.Int, mlist []*big.Int, M *big.Int, pm map[string]interface{}) {
	for i, ue := range UEs {
		ue.DecryptPM(p, M, mlist[i], pm)
	}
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
			n = rand.Int63n(p.Int64()-1) + 1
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

func String2Int(strArr []string) []int {
	res := make([]int, len(strArr))

	for index, val := range strArr {
		res[index], _ = strconv.Atoi(val)
	}

	return res
}
func byteTostring(buf []byte) []string {
	var strbuf []string
	var j int = 0
	for i, _ := range buf {
		if buf[i] == ' ' {
			str := string(buf[j:i])
			j = i + 1
			strbuf = append(strbuf, str)
		}
		if i == len(buf)-1 {
			str := string(buf[j : i+1])

			strbuf = append(strbuf, str)
		}

	}
	return strbuf
}
func GiveUEsid(name string) {
	for _, ue := range UEsBuffer {
		ue.Get_SID(name)
	}
}

func traceMemStats() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	log.Printf("Alloc:%d(bytes) HeapIdle:%d(bytes) HeapReleased:%d(bytes)", ms.TotalAlloc, ms.HeapIdle, ms.HeapReleased)
}
func main() {
	/*
		sp = new(role.Serviceprovider)
		var ue *role.PID
		ue = new(role.PID)
		sp.Initkey()
		m, g, p, y, s1, s2 := sp.SignContent()
		if ue.VerifySign(m, g, p, y, s1, s2) == true {
			fmt.Println("yes")
		} else {
			fmt.Println("false")
		}

	*/
	fmt.Println("----------------------------------------------------------------")
	traceMemStats()

	p := GenerateBigPrimeP(5)
	fmt.Printf("p is %v", p)
	primeOrder.Mod(primeOrder, p)

	//初始化阶段
	fmt.Println("----------------------------------------------------------------")

	//printUE()
	util.GetMainLogger().Infof("Start to boost blockchain \n")
	boostNetwork() //初始化区块链
	sp = role.InitSP("txreading", chain)
	util.GetMainLogger().Infof("Finished boosting blockchain \n")

	util.GetMainLogger().Infof("Start to boost user \n")
	UEsBuffer = initUEsBuffer() //初始化用户

	util.GetMainLogger().Infof("The initialization of UE is complete,UE's long-term publickey:\n")

	util.GetMainLogger().Infof("Start to boost OperatorAgent \n")
	boostUsers() //初始化OA
	role.InitUser(OAs, num_OA)
	util.GetMainLogger().Infof("Finished boosting OperatorAgent \n")

	//进行洗牌操作
	util.GetMainLogger().Infof("forwardshuffle is start\n")
	miner = initializeMinerAndStartMining(*OAs[2])

	HandAddUser()

	HandShuffle(UEsBuffer, OAs)

	util.GetMainLogger().Infof("forwardshuffle is done\n")

	//开始挖矿,这里把生成的假名生成参数放进交易池里。
	chain = miner.HandMining(OAs[2].Oa.GenerateByteG())
	upgrateChain()

	//挖矿成功，用户获取自己的假名
	//用户通过访问区块链，获取假名生成参数，再生成假名
	handSyncUE(UEsBuffer, OAs[2].GetChain().GetLatestBlock().GetLastTransaction().Outputs.Bytescript)
	util.GetMainLogger().Infof("Users obtains  pseudonym\n")

	//用户请求服务，sp检查服务有效时间，同意则发给OA

	err := sp.CheckExpiryTime(UEsBuffer) //检查服务的有效时间
	if err != nil {
		util.GetMainLogger().Errorf("Failed to agree the expirytime:%s\n", err)
		os.Exit(1)
	}

	var publick_Key *big.Int
	var M *big.Int
	var g *big.Int
	var mlist []*big.Int

	publick_Key = new(big.Int)
	M = new(big.Int)
	g = new(big.Int)

	//OA建群，群里包括每个用户的假名，由公私钥组成
	util.GetMainLogger().Infof("OA establishes a group and stores it in the block chain,\n")
	bytegroup, RD := OAs[2].CreateGroup(UEsBuffer)
	MiningAndUpgrateChain(bytegroup)
	MiningAndUpgrateChain(RD)
	sp.GetGroupInformation(sp.Chain.GetLatestBlock().GetLastTransaction().Outputs.Bytescript)
	GiveUEsid(sp.SID)
	//OA进行公共加密密钥的计算

	publick_Key, M, g, mlist = OAs[2].GenerateGroupKey(UEsBuffer, primeOrder)

	util.GetMainLogger().Infof("publick_key'length is %d\n", publick_Key.BitLen())
	util.GetMainLogger().Infof("g'length is %d\n", g.BitLen())
	util.GetMainLogger().Infof("M'length is %d\n", M.BitLen())
	//服务推送阶段
	//群里的用户都可以解密。由于解密前先进行验证，故用户不会解密自己不需要的内容
	var pm map[string]interface{}

	pm = sp.ContentPush(M, publick_Key, g) //sp推送服务

	ReceiveContent(UEsBuffer, primeOrder, mlist, M, pm) //群组解密内容

	traceMemStats()
}
