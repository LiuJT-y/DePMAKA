package role

import(
	"myProject/forwardshuffle"
	"myProject/util"

	"time"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/protobuf"
	
	"crypto/sha256"
)


type RSU struct{

	Oa forwardshuffle.OperatorAgent
	PrivateKey kyber.Scalar
	PublicKey kyber.Point
	//gm=v.oa.G

}



func (r *RSU) InitRSU(){
	if r.Oa.PrivateKey == nil || r.Oa.PublicKey == nil {
		r.Oa.InitOA()
	}
	// 使用相同的 suite
	suite := r.Oa.Suite
	// 生成随机标量 d
	d := suite.Scalar().Pick(suite.RandomStream())
	// 获取 OA 的私钥 xOA 和公钥 yOA
	xOA := r.Oa.PrivateKey
	yOA := r.Oa.PublicKey
	// 计算公钥 g^d
	publicKey := suite.Point().Mul(d, nil)
	r.PublicKey = publicKey
 	// 计算 H(r.publicKey) 
 	publicKeyBytes, err := r.PublicKey.MarshalBinary()
 	if err != nil {
		panic(fmt.Sprintf("failed to serialize public key: %v", err))
 	}
	h := util.HashStruct(suite, publicKeyBytes)
	// 计算私钥 d + xOA*H(yOA)，其中 xOA 是 OA 的私钥 
	xOAH := suite.Scalar().Mul(xOA, h)
	privateKey := suite.Scalar().Add(d, xOAH)
	r.PrivateKey = privateKey

}

//验证签名
func (r *RSU) VerifySignature(suite kyber.Group, q QStruct) bool {
    PkBytes, _ := q.Pk.MarshalBinary()
    TBytes, _ := []byte(q.T.Format(time.RFC3339Nano))
    H := util.HashStruct(suite, PkBytes, TBytes)

    H_div_s := suite.Scalar().Div(H, q.s)
    Pk_r_div_s := suite.Point().Mul(H_div_s, q.Pk)

    // 计算 (gm^(H(Pk||T)/s)) * (Pk^(r/s))
    leftSide := suite.Point().Add(H_div_s, Pk_r_div_s)
    return leftSide.Equal(q.r)
}





// RSU需要生成一个随机值k_rsu，然后计算
// r_0=g^k_rsu
// r_1=gm^k_rsu
// sk_0=Pk^k_rsu
// sk_1=h^k_rsu
// PTK_rsu=H(y_rsu||r_0||r_1||Q||sk_0||sk_1)
// ACK_rsu=H(sk_0||sk_1||PTK_rsu||y_rsu||r_0||r_1)
// d_rsu=x_rsu+k_rsu*H(y_rsu||r_0||r_1||ACK_rsu||T_1)
// 其中，g=nil,gm=r.Oa.G,y_rsu=r.PublicKey,x_rsu=r.PrivateKey
// Q就是需要把从v那边接收到的Q的参数按顺序连起来，T_1是此时时间
// 最后返回{y_rsu, r_0, r_1, ACK_rsu, d_rsu, T_1}

type RSUResult struct {
	Y_rsu   kyber.Point
	R_0     kyber.Point
	R_1     kyber.Point
	ACK_rsu kyber.Scalar
	D_rsu   kyber.Scalar
	T_1     time.Time
}

func (r *RSU) GenerateValuesAndCompute(suite kyber.Group, Q QStruct) RSUResult {
	suite := r.Oa.Suite

	// 生成随机标量 k_rsu
	k_rsu := suite.Scalar().Pick(suite.RandomStream())

	// 计算 r_0 = g^k_rsu
	r_0 := suite.Point().Mul(k_rsu, nil)

	// 计算 r_1 = gm^k_rsu，其中 gm = r.Oa.G
	r_1 := suite.Point().Mul(k_rsu, r.Oa.G)

	// 计算 sk_0 = Pk^k_rsu
	sk_0 := suite.Point().Mul(k_rsu, Q.Pk)

	// 计算 sk_1 = h^k_rsu
	sk_1 := suite.Point().Mul(k_rsu, Q.h)

	// 获取 y_rsu = r.PublicKey
	y_rsu := r.PublicKey

	// 获取 T_1 = 当前时间
	T_1 := time.Now()

	// 计算 PTK_rsu = H(y_rsu ||r_0||r_1|| Q || sk_0 || sk_1)
	y_rsuBytes, _ := y_rsu.MarshalBinary()
	r_0Bytes, _ := r_0.MarshalBinary()
	r_1Bytes, _ := r_1.MarshalBinary()
	QBytes := append(Q.Pk.MarshalBinary(), Q.h.MarshalBinary()...)
	QBytes = append(QBytes, Q.r.MarshalBinary()...)
	QBytes = append(QBytes, Q.s.MarshalBinary()...)
	TBytes := []byte(Q.T.Format(time.RFC3339Nano))
	QBytes = append(QBytes, TBytes...)
	sk_0Bytes, _ := sk_0.MarshalBinary()
	sk_1Bytes, _ := sk_1.MarshalBinary()

	PTK_rsu := util.HashStruct(y_rsuBytes, r_0Bytes, r_1Bytes, QBytes, sk_0Bytes, sk_1Bytes)

	// 计算 ACK_rsu = H(sk_0 || sk_1 || PTK_rsu || y_rsu || r_0 || r_1)
	r_0Bytes, _ := r_0.MarshalBinary()
	r_1Bytes, _ := r_1.MarshalBinary()

	ACK_rsu := util.HashStruct(sk_0Bytes, sk_1Bytes, PTK_rsu.Bytes(), y_rsuBytes, r_0Bytes, r_1Bytes)

	// 计算 d_rsu = x_rsu + k_rsu * H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)
	T_1Bytes := []byte(T_1.Format(time.RFC3339Nano))
	H_final := util.HashStruct(y_rsuBytes, r_0Bytes, r_1Bytes, ACK_rsu.Bytes(), T_1Bytes)

	k_rsu_H_final := suite.Scalar().Mul(k_rsu, H_final)
	d_rsu := suite.Scalar().Add(r.PrivateKey, k_rsu_H_final)

	
	// 返回结果
	return RSUResult{
		Y_rsu:   y_rsu,
		R_0:     r_0,
		R_1:     r_1,
		ACK_rsu: ACK_rsu,
		D_rsu:   d_rsu,
		T_1:     T_1,
	}
}


func (r *RSU) VerifyACK_2(
    suite kyber.Group,
    sk_0, sk_1 kyber.Point,
    PTK_v kyber.Scalar,
    Pk, h, r, s kyber.Point,
    T_2 time.Time,
    ACK_v kyber.Scalar,
) bool {
    // 将 Q 的各个属性序列化为字节
    QBytes := serializeQ(Pk, h, r, s, T_2)

    // 序列化 sk_0, sk_1, 和 PTK_v
    sk_0Bytes, _ := sk_0.MarshalBinary()
    sk_1Bytes, _ := sk_1.MarshalBinary()
    PTK_vBytes := PTK_v.Bytes()

    // 计算 ACK_v_1 = H(sk_0 || sk_1 || PTK_v || Q || T_2)
    ACK_v_1 := util.HashStruct(suite, sk_0Bytes, sk_1Bytes, PTK_vBytes, QBytes)

    // 验证 ACK_v 是否匹配
    return ACK_v_1.Equal(ACK_v)
}

// 辅助函数：序列化 Q 的属性
func serializeQ(Pk, h, r, s kyber.Point, T_2 time.Time) []byte {
    PkBytes, _ := Pk.MarshalBinary()
    hBytes, _ := h.MarshalBinary()
    rBytes, _ := r.MarshalBinary()
    sBytes, _ := s.MarshalBinary()

    QBytes := append(PkBytes, hBytes...)
    QBytes = append(QBytes, rBytes...)
    QBytes = append(QBytes, sBytes...)

    // 序列化时间
    TBytes := []byte(T_2.Format(time.RFC3339Nano))
    QBytes = append(QBytes, TBytes...)

    return QBytes
}


