package role

import(
	"myProject/forwardshuffle"
	"myProject/core"
	"myProject/util"
	"time"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/protobuf"
	
)

type vehicle struct(){
	Address    rsa.PublicKey
	key        *rsa.PrivateKey

	w kyber.Scalar
	k kyber.Scalar

	oa forwardshuffle.OperatorAgent
	
	Pk kyber.Point
	h kyber.Point
	r kyber.Point
	s kyber.Point
	T time.Time

	x kyber.Scalar
	chain core.Blockchain

}
// CreateVehicle 创建一个新的 Vehicle 对象并与区块链实例关联
func CreateVehicle(chain core.Blockchain) *vehicle {
	// 创建一个新的 vehicle 对象
	vehicle := createVehicle()

	// 将区块链实例关联到 vehicle
	vehicle.chain = chain

	// 可以在这里做其他初始化（如注册车辆等）

	return vehicle
}

// createVehicle 创建一个新的车辆对象
func createVehicle() *vehicle {
	var v vehicle

	// 创建 RSA 密钥对
	account, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		// 错误处理
		v.getLogger().Errorf("Cannot create account: %s\n", err)
		return nil
	}

	// 设置车辆的公钥和私钥
	v.Address = account.PublicKey
	v.key = account

	// 初始化其他字段
	v.oa = forwardshuffle.OperatorAgent{}
	// 可以添加更多初始化逻辑，如生成车辆的密钥对等
	v.InitVehicle()

	// 输出调试日志
	v.getLogger().Debugf("Created a vehicle with Address: %v\n", v.Address)

	return &v
}

func (v *vehicle) GetShortIdentity() string {
	return util.GetShortIdentity(v.Address)
}

func (v *vehicle) InitVehicle(){
	// 使用相同的 suite
	suite := v.oa.Suite
	a := suite.Scalar().Pick(suite.RandomStream())
	v.x = a
	//v.w = a
	b := suite.Scalar().Pick(suite.RandomStream())
	
	v.h = suite.Point().Mul(a, nil)
	v.Pk = suite.Point().Mul(a, nil)
	v.r = suite.Point().Mul(a, v.oa.G)

	v.T = time.Now()
	s := v.CalculateS(x)
	
}

// 哈希函数
func hash(values ...[]byte) kyber.Scalar {
	h := sha256.New()
	for _, v := range values {
		h.Write(v)
	}
	digest := h.Sum(nil)
	return v.oa.Suite.Scalar().SetBytes(digest)
}

func (v *vehicle) CalculateS(x kyber.Scalar) kyber.Scalar{
	// 将 Pk, h 和 T 转换为字节数组
	PkBytes, _ := v.Pk.MarshalBinary()
	hBytes, _ := v.h.MarshalBinary()
	TBytes := []byte(v.T.Format(time.RFC3339Nano))

	H := hash(PkBytes, hBytes, TBytes)
	term1 := v.oa.Suite.Scalar().Add(H,v.oa.Suite.Scalar().Mul(x,v.r))
	kInv := v.oa.Suite.Scalar().Inv(v.k)
	v.s = v.oa.Suite.Scalar().Mul(term1,kInv)
	return v.s
}


// QStruct 是包含 Q 的结构体
type QStruct struct {
	Pk kyber.Point
	h  kyber.Point
	r  kyber.Point
	s  kyber.Scalar
	T  time.Time
}

// GetQ 返回 QStruct
func (v *vehicle) GetQ() QStruct {
	return QStruct{
		Pk: v.Pk,
		h:  v.h,
		r:  v.r,
		s:  v.s,
		T:  v.T,
	}
}

func (v *vehicle) VerifyRSU(result RSUResult) bool {
	suite := v.oa.Suite

	// 计算 H(y_rsu)
	y_rsuBytes, _ := result.Y_rsu.MarshalBinary()
	H_y_rsu := hash(y_rsuBytes)

	// 计算 H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)
	r_0Bytes, _ := result.R_0.MarshalBinary() 
	r_1Bytes, _ := result.R_1.MarshalBinary() 
	ACK_rsuBytes := result.ACK_rsu.Bytes()
	T_1Bytes := []byte(result.T_1.Format(time.RFC3339Nano))

	H_combined := hash(y_rsuBytes, r_0Bytes, r_1Bytes, ACK_rsuBytes, T_1Bytes)

	// 计算 y_oa^H(y_rsu)
	y_oa_H_y_rsu := suite.Point().Mul(H_y_rsu, v.oa.PublicKey)

	// 计算 r_0^H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)
	r_0_H_combined := suite.Point().Mul(H_combined, result.R_0)

	// 计算 y_rsu * (y_oa^H(y_rsu)) * r_0^H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)
	rightSide := suite.Point().Mul(nil, result.Y_rsu) // 初始化为 y_rsu
	rightSide.Add(rightSide, y_oa_H_y_rsu)           // y_rsu * y_oa^H(y_rsu)
	rightSide.Add(rightSide, r_0_H_combined)         // y_rsu * y_oa^H(y_rsu) * r_0^H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)

	// 计算 g^d_rsu
	g_d_rsu := suite.Point().Mul(result.D_rsu, nil) // g 为 nil 时，意味着使用生成器点（通常是 g）

	// 验证 g^d_rsu 是否等于 y_rsu * (y_oa^H(y_rsu)) * r_0^H(y_rsu || r_0 || r_1 || ACK_rsu || T_1)
	return g_d_rsu.Equal(rightSide)
}
 
func (v *vehicle) ComputeKeys(result RSUResult) (kyber.Point, kyber.Point, kyber.Scalar) {
	suite := v.oa.Suite

	// 计算 sk_0 = r_1^x
	sk_0 := suite.Point().Mul(v.k, result.R_1)

	// 计算 sk_1 = r_0^w
	sk_1 := suite.Point().Mul(v.w, result.R_0)

	// 计算 PTK_v = H(y_rsu || r_0 || r_1 || Q || sk_0 || sk_1)
	y_rsuBytes, _ := result.Y_rsu.MarshalBinary()
	r_0Bytes, _ := result.R_0.MarshalBinary()
	r_1Bytes, _ := result.R_1.MarshalBinary()
	QBytes := append(v.Pk.MarshalBinary(), v.h.MarshalBinary()...)
	QBytes = append(QBytes, v.r.MarshalBinary()...)
	QBytes = append(QBytes, v.s.MarshalBinary()...)
	TBytes := []byte(v.T.Format(time.RFC3339Nano))
	QBytes = append(QBytes, TBytes...)
	sk_0Bytes, _ := sk_0.MarshalBinary()
	sk_1Bytes, _ := sk_1.MarshalBinary()

	PTK_v := hash(y_rsuBytes, r_0Bytes, r_1Bytes, QBytes, sk_0Bytes, sk_1Bytes)

	return sk_0, sk_1, PTK_v
}
//sk_0, sk_1, PTK_v := v.ComputeKeys(rsuResult)

func (v *vehicle) VerifyACK(result RSUResult, sk_0, sk_1 kyber.Point, PTK_v kyber.Scalar) bool {
	suite := v.oa.Suite

	// 计算 ACK_rsu_1 = H(sk_0 || sk_1 || PTK_v || y_rsu || r_0 || r_1)
	sk_0Bytes, _ := sk_0.MarshalBinary()
	sk_1Bytes, _ := sk_1.MarshalBinary()
	PTK_vBytes := PTK_v.Bytes()
	y_rsuBytes, _ := result.Y_rsu.MarshalBinary()
	r_0Bytes, _ := result.R_0.MarshalBinary()
	r_1Bytes, _ := result.R_1.MarshalBinary()

	ACK_rsu_1 := hash(sk_0Bytes, sk_1Bytes, PTK_vBytes, y_rsuBytes, r_0Bytes, r_1Bytes)

	// 验证 ACK_rsu_1 是否等于 ACK_rsu
	return ACK_rsu_1.Equal(result.ACK_rsu)
}

func (v *vehicle) SendACK(result RSUResult, sk_0, sk_1 kyber.Point, PTK_v kyber.Scalar) (kyber.Scalar, time.Time) {
	suite := v.oa.Suite

	// 计算 T_2 = 当前时间
	T_2 := time.Now()

	// 计算 ACK_v = H(sk_0 || sk_1 || PTK_v || Q || T_2)
	QBytes := append(v.Pk.MarshalBinary(), v.h.MarshalBinary()...)
	QBytes = append(QBytes, v.r.MarshalBinary()...)
	QBytes = append(QBytes, v.s.MarshalBinary()...)
	TBytes := []byte(T_2.Format(time.RFC3339Nano))
	QBytes = append(QBytes, TBytes...)

	sk_0Bytes, _ := sk_0.MarshalBinary()
	sk_1Bytes, _ := sk_1.MarshalBinary()
	PTK_vBytes := PTK_v.Bytes()

	ACK_v := hash(sk_0Bytes, sk_1Bytes, PTK_vBytes, QBytes, TBytes)

	// 返回 ACK_v 和 T_2
	return ACK_v, T_2
}

//V2V相关函数
//（a） 
type Q_i struct {
	Pk kyber.Point
	A_i  kyber.Point
	T_0  time.Time
	r  kyber.Point
	s  kyber.Point
	Alpha_i kyber.Scalar
}
func (v *vehicle) V2V_1 () Q_i {
	suite := v.oa.Suite
	Alpha_i := suite.Scalar().Pick(suite.RandomStream())
	A_i := suite.Point().Mul(Alpha_i,v.Pk)
	T_0 := time.Now()
	return Q_i{
		Pk : v.Pk
		A_i : A_i
		T_0 : T_0
		r : v.r
		s : v.s
		Alpha_i : Alpha_i
	}
} 

//(b)
type V_info struct {
	R_j []byte
	ACK_j  kyber.Point
	r  kyber.Point
	s  kyber.Point
	A_j kyber.Point
	K_j_iBytes []byte
	PTK_jBytes []byte
}
func (v *vehicle) V2V_2 (q Q_i) V_info{
	suite := v.oa.Suite
	
	Alpha_j := suite.Scalar().Pick(suite.RandomStream())
	A_j := suite.Point().Mul(Alpha_j, v.Pk)
	
	K_ji := suite.Point().Mul(v.x, q.A_i)
	K_j_i := suite.Point().Mul(Alpha_j, K_ji)
	
	pkBytes, _ := v.Pk.MarshalBinary() 
	AjBytes, _ := A_j.MarshalBinary()  
	T_0Bytes := []byte(q.T_0.Format(time.RFC3339Nano)) 
	R := append(pkBytes, AjBytes...)
	R = append(R, T_0Bytes...)

	// 将 Q_i 的各个字段转换为字节数组
	pkBytes, _ := q.Pk.MarshalBinary()
	A_iBytes, _ := q.A_i.MarshalBinary()
	T_0Bytes := []byte(q.T_0.Format(time.RFC3339Nano))
	rBytes, _ := q.r.MarshalBinary()
	sBytes, _ := q.s.MarshalBinary()
	qBytes := append(pkBytes, A_iBytes...)
	qBytes = append(qBytes, T_0Bytes...)
	qBytes = append(qBytes, rBytes...)
	qBytes = append(qBytes, sBytes...)

	K_j_iBytes, _ := K_j_i.MarshalBinary()
	
	data := append(qBytes, R...)
	data = append(data, K_j_iBytes...)
	PTK_j := hash(data)

	PTK_jBytes := PTK_j.Bytes()
	ACK_j := hash(K_j_iBytes, PTK_jBytes, R)

	PkBytes, _ := v.Pk.MarshalBinary()
	h_j := suite.Point().Mul(R, nil)
	hBytes, _ := h_j.MarshalBinary()
	TBytes := []byte(q.T_0.Format(time.RFC3339Nano))

	H := hash(PkBytes, hBytes, TBytes)
	r_j := suite.Point().Mul(ACK_j, nil)
	term1 := suite.Scalar().Add(H, suite.Scalar().Mul(v.x, r_j))
	kInv := suite.Scalar().Inv(ACK_j)
	v.s = suite.Scalar().Mul(term1,kInv)
	v.r = r_j

	return V_info{
		R_j : R
		ACK_j : ACK_j
		r : v.s
		s : v.r
		A_j : A_j
		K_j_iBytes : K_j_iBytes
		PTK_jBytes : PTK_jBytes
	}
}

//(c)
type V3 struct {
	y bool
	ACK_i kyber.Scalar
	T_2 time.Time
}
func (v *vehicle) V2V_3 (v_info V_info, q_i Q_i) V3{
	suite := v.oa.Suite

	K_ij := suite.Point().Mul(v.x, v_info.A_j)
	K_i_j := suite.Point().Mul(q_i.Alpha_i, K_ij)
	
	pkBytes, _ := q_i.Pk.MarshalBinary()
	A_iBytes, _ := q_i.A_i.MarshalBinary()
	T_0Bytes := []byte(q_i.T_0.Format(time.RFC3339Nano))
	rBytes, _ := q_i.r.MarshalBinary()
	sBytes, _ := q_i.s.MarshalBinary()

	qBytes := append(pkBytes, A_iBytes...)
	qBytes = append(qBytes, T_0Bytes...)
	qBytes = append(qBytes, rBytes...)
	qBytes = append(qBytes, sBytes...)
	
	KijBytes := K_i_j.MarshalBinary()

	PTK_i := hash(qBytes, v_info.R_j, KijBytes)

	PTKiBytes := PTK_i.Bytes()
	ACK_j_1 := hash(KijBytes, PTKiBytes, v_info.R_j)

	T_2 := time.Now()
	T_2Bytes := []byte(T_2.Format(time.RFC3339Nano))

	ACK_i := hash(KijBytes, PTKiBytes, qBytes, T_2Bytes)

	return V3{
	y : ACK_j_1.Equal(v_info.ACK_j)
	ACK_i : ACK_i
	T_2 : T_2
	}
}

//(d)
func (v *vehicle) V2V_4 (v_3 V3, v_info V_info, q_i Q_i) bool{
	pkBytes, _ := q_i.Pk.MarshalBinary()
	A_iBytes, _ := q_i.A_i.MarshalBinary()
	T_0Bytes := []byte(q_i.T_0.Format(time.RFC3339Nano))
	rBytes, _ := q_i.r.MarshalBinary()
	sBytes, _ := q_i.s.MarshalBinary()

	qBytes := append(pkBytes, A_iBytes...)
	qBytes = append(qBytes, T_0Bytes...)
	qBytes = append(qBytes, rBytes...)
	qBytes = append(qBytes, sBytes...)

	ACK_i_1 := hash(v_info.K_j_iBytes, v_info.PTK_jBytes, qBytes, v_3.T_2)

	return ACK_i_1.Equal(v_3.ACK_i)
}

//V2MV
func (v *vehicle) BroadcastGroupInfo(SID string, pk *big.Int, com []byte, t int64, r *big.Int, s *big.Int) {
    payload := map[string]interface{}{
        "SID": SID,
        "pk":  pk.String(),
        "com": com,
        "t":   t,
        "r":   r.String(),
        "s":   s.String(),
    }
    // 假设 Broadcast 是一个已有的区块链广播函数
    Broadcast(payload)
}

func (v *vehicle) GenerateGroupKey(UEsBuffer []*PID, primeOrder *big.Int) (*big.Int, error) {
    var alist []*big.Int // g^x，用来生成公共密钥

    g := bytesToInt(pointTobyte(user.Oa.G))
    g.Mod(g, primeOrder)

    for i := 0; i < len(UEsBuffer); i++ {
        temp := new(big.Int)
        x := bytesToInt(scalarTobyte(UEsBuffer[i].Pk.Privatekey))
        x.Mod(x, primeOrder)
        value := temp.Exp(g, x, nil)
        alist = append(alist, value)
    }

    M := big.NewInt(1)
    mlist := make([]*big.Int, len(UEsBuffer))
    for i := range UEsBuffer {
        mi := GeneratePrime()
        M.Mul(M, mi)
        mlist[i] = mi
    }

    groupKey := new(big.Int)
    for i, mi := range mlist {
        Mi := new(big.Int).Div(M, mi)
        Yi := ModularInverse(Mi, mi)
        temp := new(big.Int).Mul(alist[i], Mi)
        temp.Mul(temp, Yi).Mod(temp, M)
        groupKey.Add(groupKey, temp).Mod(groupKey, M)
    }

    return groupKey, nil
}





