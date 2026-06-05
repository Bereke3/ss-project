package proto

// UserKeyBundle представляет начальный материал ключей, загруженный пользователем на сервер
type UserKeyBundle struct {
	BundleID         string `json:"bundle_id"`
	IdentityKey      []byte `json:"identity_key"`
	SignedPreKey     []byte `json:"signed_prekey"`
	OneTimePreKey    []byte `json:"one_time_prekey"`
	SigningPublicKey []byte `json:"signing_public_key"`
	SignedPreKeySig  []byte `json:"signed_prekey_sig"`
}

// EncryptedPayload представляет зашифрованное сообщение в пути
type EncryptedPayload struct {
	SenderIdentity  []byte `json:"from_identity"`
	TargetBundleID  string `json:"target_bundle_id,omitempty"`
	EphemeralPubKey []byte `json:"ephemeral_key"`
	AuthNonce       []byte `json:"nonce"`
	CiphertextData  []byte `json:"ciphertext"`
}
