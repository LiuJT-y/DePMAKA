package core

import (
	"bytes"
	"crypto/md5"
	"crypto/rsa"
	_ "errors"
	"fmt"

	"myProject/util"
)

// TransactionInput is a reference to an output of a previous transaction
type TransactionInput struct {
	PrevtxMap   []byte //所属块的块ID
	OutputIndex uint32 //也就是ID
	Signature   []byte //本条交易的签名
}

// TransactionOutput contains instructions for sending bitcoins.
type TransactionOutput struct {
	Bytescript []byte
	Address    rsa.PublicKey //这里本来是收款方的地址，由于OA需要与其他所有OA共识，这里就将其当作是发出这条消息的矿工的地址
}

// Transaction contains a list of Inputs and	 Outputs.
// To become a valid transation, it must contain the all signatures
// from all users
type Transaction struct {
	ID      string
	Inputs  TransactionInput
	Outputs TransactionOutput
	Sender  rsa.PublicKey //这里改做miner的地址，也就是生成这条交易的实体的地址
}

// CreateTransaction create a transaction with specified count of inputs and outputs
func CreateTransaction() *Transaction {
	var tran *Transaction
	tran = new(Transaction)
	tran.ID = util.GetShortedUniqueId()
	return tran
}

/*
 * Get the raw data to sign.
 * Basically it seralizes the transaction except the signature field
 */
func (tran *Transaction) getRawDataToSign() []byte {
	var data []byte
	data = appendUint32(data, tran.Inputs.OutputIndex)
	data = append(data, tran.Inputs.PrevtxMap[:]...)
	//data = append(data, tran.Inputs.Signature...)
	//data = appendUint64(data, tran.Outputs.Value)
	data = append(data, tran.Outputs.Bytescript[:]...)
	data = appendAddress(data, &tran.Outputs.Address)

	return data
}

// GetRawDataToHash Get the raw data to hash the whole transaction
func (tran *Transaction) GetRawDataToHash() []byte {
	var data []byte

	data = appendUint32(data, tran.Inputs.OutputIndex)
	data = append(data, tran.Inputs.PrevtxMap[:]...)
	data = append(data, tran.Inputs.Signature...)

	data = append(data, tran.Outputs.Bytescript[:]...)
	data = appendAddress(data, &tran.Outputs.Address)

	return data
}

// GetRawDataToHashForTest Get the raw data to hash the whole transaction
func (tran *Transaction) GetRawDataToHashForTest() []byte {
	return tran.GetRawDataToHash()
}

// SignTransaction Sign a transaction in place (in practice, it should be called by each signer individually)
func (tran *Transaction) SignTransaction(signers *rsa.PrivateKey) error { //miner的私钥进行签名
	/*
		if len(signers) != len(tran.Inputs) {
			return errors.New("Number of signers mismatch that of Inputs")
		}
	*/
	data := tran.getRawDataToSign()
	signature, err := util.Sign(data, signers)
	if err != nil {
		return err
	}
	tran.Inputs.Signature = signature
	return nil
}

// VerifyTransaction Verify whether a transaction has valid signatures.
// Note that it doesn't verify whether the transaction is valid in the chain.
func (tran *Transaction) VerifyTransaction(inputAddresses *rsa.PublicKey) error { //miner的公钥进行验证
	//if len(inputAddresses) != len(tran.Inputs) {
	//	return errors.New("Number of Addresses mismatch that of Inputs")
	//}
	data := tran.getRawDataToSign()

	err := util.VerifySignature(data, tran.Inputs.Signature, inputAddresses)
	if err != nil {
		return err
	}
	return nil
}

// Print details of transaction input
func (input TransactionInput) Print() string {
	return fmt.Sprintf("TransactionInput:%s[PrevtxMap:%s,OutputIndex:%x,Signature:%x],",
		util.Hash(input),
		util.HashBytes(input.PrevtxMap),
		input.OutputIndex,
		md5.Sum(input.Signature),
	)
}

// Print details of transaction output
func (output TransactionOutput) Print() string {
	return fmt.Sprintf("TransactionOutput:%s[Address:%v],[bytescript:%s]",
		util.Hash(output),
		util.GetShortIdentity(output.Address),
		util.HashBytes(output.Bytescript))

}

// Print details of transaction
func (tran Transaction) Print() string {
	var buffer bytes.Buffer

	buffer.WriteString(tran.Inputs.Print())
	buffer.WriteString(tran.Outputs.Print())

	return fmt.Sprintf("Transaction:%s[%s]", tran.ID, buffer.String())
}
func (tran *Transaction) Getoutputdata() []byte {
	return tran.Outputs.Bytescript
}
