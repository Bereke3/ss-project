package ratchet

import "securechat/internal/crypto"

type Ratchet struct {
	ChainKey []byte
}

func NewRatchet(sharedSecret []byte, publicKey []byte) (*Ratchet, error) {
	rootKey, err := crypto.HKDF(sharedSecret, nil, "root-key", 32)
	if err != nil {
		return nil, err
	}

	chainInput := append([]byte{}, rootKey...)
	chainInput = append(chainInput, publicKey...)

	chainKey, err := crypto.HKDF(chainInput, nil, "chain-key", 32)
	if err != nil {
		return nil, err
	}

	return &Ratchet{
		ChainKey: chainKey,
	}, nil
}

func (r *Ratchet) NextMessageKey() ([]byte, error) {
	messageKey, err := crypto.HKDF(r.ChainKey, nil, "message-key", 32)
	if err != nil {
		return nil, err
	}

	nextChainKey, err := crypto.HKDF(r.ChainKey, nil, "next-chain-key", 32)
	if err != nil {
		return nil, err
	}

	r.ChainKey = nextChainKey
	return messageKey, nil
}
