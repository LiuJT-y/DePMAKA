package forwardshuffle

import (
	"github.com/juju/loggo"
	"go.dedis.ch/protobuf"
	"log"
	"math/rand"
	"myProject/util"
	"os"
	"reflect"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/proof"
	"go.dedis.ch/kyber/v4/shuffle"
	"go.dedis.ch/kyber/v4/suites"
	"go.dedis.ch/kyber/v4/util/random"
)

type OperatorAgent struct {
	UEsBuffer []kyber.Point //存储UE的假名
	pf        []byte
	//Roundkey   kyber.Scalar
	PublicKey   kyber.Point   //公钥
	PrivateKey  kyber.Scalar  //私钥
	Suite       suites.Suite

	Is_first_OA bool
	Is_last_OA  bool
	
	Pm          MsgData
	Seri_number int
	numberE     int
	RoundKey    kyber.Scalar
	G           kyber.Point
}
type MsgData struct {
	Xlist, Ylist, X, new_keys, UEsBuffer, PublicKey, proof, byteG []byte
}
type PointList struct {
	Points []kyber.Point
}

var oa [4]OperatorAgent

// 假设OA的数量是固定的，以数组表示。一个OA进行shuffle并生成相关参数后，令下一个OA的pm等于这个OA的pm.第一个OA不用进行验证，最后一个OAshuffle后不需要再发送
func (o *OperatorAgent) InitOA() {
	suite := edwards25519.NewBlakeSHA256Ed25519()
	a := suite.Scalar().Pick(suite.RandomStream())
	A := suite.Point().Mul(a, nil)
	o.PrivateKey = a
	o.PublicKey = A
	o.Suite = suite
	o.numberE = rand.Intn(10)
	o.RoundKey = suite.Scalar().Pick(random.New())
}

func (o *OperatorAgent) verifyShuffle(Suite suites.Suite) bool {

	pre_UE_list := ProtobufDecodePointList(o.Pm.new_keys)

	o.UEsBuffer = ProtobufDecodePointList(o.Pm.UEsBuffer)
	Xlist := ProtobufDecodePointList(o.Pm.Xlist)
	Ylist := ProtobufDecodePointList(o.Pm.Ylist)
	preX := ProtobufDecodePointList(o.Pm.X)
	prePublickey := o.Suite.Point()
	var _ = prePublickey.UnmarshalBinary(o.Pm.PublicKey)

	verifier := shuffle.Verifier(Suite, nil, prePublickey, preX, pre_UE_list, Xlist, Ylist)
	err1 := proof.HashVerify(Suite, "PairShuffle", verifier, o.Pm.proof)
	if err1 != nil {
		panic("Shuffle verify failed:" + err1.Error())
	}
	return true
}
func (o *OperatorAgent) getLogger() loggo.Logger {
	return util.GetforwardshuffleLogger()
}
func (o *OperatorAgent) ReverseShufflingOA(Suite suites.Suite) MsgData {

	if o.Is_last_OA == false {
		if o.verifyShuffle(Suite) {
			o.getLogger().Infof("Pass the verify, perform the next shuffle\n")
		}
	}
	X := make([]kyber.Point, len(o.UEsBuffer))
	for i := 0; i < len(o.UEsBuffer); i++ {
		X[i] = o.Suite.Point().Mul(o.PrivateKey, nil)
	}
	rand := random.New()
	Xbar, Ybar, prover := shuffle.Shuffle(o.Suite, nil, o.PublicKey, X, o.UEsBuffer, rand)
	prf, err := proof.HashProve(o.Suite, "PairShuffle", prover)
	if err != nil {
		panic(err.Error())
		os.Exit(1)
	}
	//fmt.Println(o.seri_number, o.UEsBuffer)

	pre_key := o.UEsBuffer
	o.pf = prf
	o.UEsBuffer = Xbar
	var X_list, Y_list, Xp, newkeys_list, UE_list PointList
	X_list.Points = Xbar
	Y_list.Points = Ybar
	Xp.Points = X
	newkeys_list.Points = pre_key
	UE_list.Points = o.UEsBuffer

	Xlist := ProtobufEncodePointList(X_list)
	Ylist := ProtobufEncodePointList(Y_list)
	Xori := ProtobufEncodePointList(Xp)
	new_keys := ProtobufEncodePointList(newkeys_list)
	bytekeys := ProtobufEncodePointList(UE_list)
	bytePublickey, _ := o.PublicKey.MarshalBinary()

	o.RoundKey = o.Suite.Scalar().Pick(random.New())
	param := MsgData{Xlist, Ylist, Xori, new_keys, bytekeys, bytePublickey, prf, nil}
	o.Pm = param
	return param

}

func (o *OperatorAgent) ForwardShufflingOA(Suite suites.Suite) MsgData {
	o.G = o.Suite.Point()
	if o.Is_first_OA == false {
		err := o.G.UnmarshalBinary(o.Pm.byteG)
		if err != nil {
			panic(err.Error())
			os.Exit(1)
		}
		o.G = o.Suite.Point().Mul(o.RoundKey, o.G)
		if o.verifyShuffle(Suite) {
			o.getLogger().Infof("Pass the verify, perform the next shuffle\n")
		}
	} else {
		o.G = o.Suite.Point().Mul(o.RoundKey, nil)
	}
	X := make([]kyber.Point, len(o.UEsBuffer))
	for i := 0; i < len(o.UEsBuffer); i++ {
		X[i] = o.Suite.Point().Mul(o.PrivateKey, nil)
	}
	rand := random.New()
	Xbar, Ybar, prover := shuffle.Shuffle(o.Suite, nil, o.PublicKey, X, o.UEsBuffer, rand)
	prf, err := proof.HashProve(o.Suite, "PairShuffle", prover)
	if err != nil {
		panic(err.Error())
		os.Exit(1)
	}
	//fmt.Println(o.seri_number, o.UEsBuffer)

	pre_key := o.UEsBuffer
	o.pf = prf
	o.UEsBuffer = Xbar
	var X_list, Y_list, Xp, newkeys_list, UE_list PointList
	X_list.Points = Xbar
	Y_list.Points = Ybar
	Xp.Points = X
	newkeys_list.Points = pre_key
	UE_list.Points = o.UEsBuffer

	Xlist := ProtobufEncodePointList(X_list)
	Ylist := ProtobufEncodePointList(Y_list)
	Xori := ProtobufEncodePointList(Xp)
	new_keys := ProtobufEncodePointList(newkeys_list)
	bytekeys := ProtobufEncodePointList(UE_list)
	bytePublickey, _ := o.PublicKey.MarshalBinary()
	byteG, err := o.G.MarshalBinary()
	if err != nil {
		panic(err.Error())
		os.Exit(1)
	}

	param := MsgData{Xlist, Ylist, Xori, new_keys, bytekeys, bytePublickey, prf, byteG}
	o.Pm = param
	return param

}

func ProtobufEncodePointList(plist PointList) []byte {
	byteNym, err := protobuf.Encode(&plist)
	if err != nil {
		panic(err.Error())
	}
	return byteNym
}

func ProtobufDecodePointList(bytes []byte) []kyber.Point {
	var aPoint kyber.Point
	var tPoint = reflect.TypeOf(&aPoint).Elem()
	suite := edwards25519.NewBlakeSHA256Ed25519()

	cons := protobuf.Constructors{
		tPoint: func() interface{} { return suite.Point() },
	}

	var msg PointList
	if err := protobuf.DecodeWithConstructors(bytes, &msg, cons); err != nil {
		log.Fatal(err)
	}
	return msg.Points
}
func (o *OperatorAgent) HandleUERegisterOA(pk []kyber.Point) []kyber.Point { //UE向OA进行注册
	for i, val := range pk {
		pk[i] = o.Suite.Point().Mul(o.RoundKey, val)
	}

	return pk
}
func (o *OperatorAgent) GenerateByteG() []byte {
	byteG, err := o.G.MarshalBinary()
	if err != nil {
		panic(err.Error())
	}
	return byteG
}

/*
下一步工作：

	 再检查一下OA的保密工作有没有做好；
	用户需要设置为结构体，包含假名，地址等
	     整理完这一切再上链


func main() {
	fmt.Println("----------------------------------------------------------------")

	for i := 0; i < num_OA; i++ {
		if i == 0 {
			oa[i].Is_first_OA = true
			oa[i].Is_last_OA = false
			for j := 0; j < num_UE; j++ {
				suite := edwards25519.NewBlakeSHA256Ed25519()
				a := suite.Scalar().Pick(suite.RandomStream())
				A := suite.Point().Mul(a, nil)
				oa[i].UEsBuffer = append(oa[i].UEsBuffer, A)
			}

			fmt.Println("the initial UESPublicKey is\n", oa[i].UEsBuffer)
		} else if i == num_OA-1 {
			oa[i].Is_first_OA = false
			oa[i].Is_last_OA = true
		} else {
			oa[i].Is_first_OA = false
			oa[i].Is_last_OA = false
		}
		oa[i].Seri_number = i
		oa[i].InitOA()
	}
	for i := 0; i < num_OA; i++ {
		oa[i].forwardshufflingOA()
	}
	fmt.Println("forwardshuffle is done,the nym is\n", oa[num_OA-1].UEsBuffer)
	//fmt.Println("the proof is\n", o.pf)
}
*/
