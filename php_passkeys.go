package lukk

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"go.laravel.com/crypt"
)

// Spomky's CredentialRecordDenormalizer writes unpadded base64url strings.
type spomkyCredential struct {
	ID              string                            `json:"publicKeyCredentialId"`
	PublicKey       string                            `json:"credentialPublicKey"`
	UserHandle      string                            `json:"userHandle"`
	Type            string                            `json:"type"`
	Transports      []protocol.AuthenticatorTransport `json:"transports"`
	AttestationType string                            `json:"attestationType"`
	AAGUID          string                            `json:"aaguid"`
	Counter         *uint32                           `json:"counter"`
	BackupEligible  bool                              `json:"backupEligible"`
	BackupStatus    bool                              `json:"backupStatus"`
	UVInitialized   bool                              `json:"uvInitialized"`
}

func supportedPHPKey(raw []byte) bool {
	pub, err := webauthncose.ParsePublicKey(raw)
	if err != nil {
		return false
	}
	switch key := pub.(type) {
	case webauthncose.EC2PublicKeyData:
		return key.Algorithm == int64(webauthncose.AlgES256)
	case webauthncose.RSAPublicKeyData:
		return key.Algorithm == int64(webauthncose.AlgRS256)
	}
	return false
}

func (q *request) importPasskey(row PHPPasskey, source *crypt.Encrypter) error {
	var record spomkyCredential
	raw, err := source.DecryptString(row.EncryptedPublicKey)
	if err != nil || json.Unmarshal([]byte(raw), &record) != nil {
		return errors.New("cannot decode PHP passkey")
	}
	enc := base64.RawURLEncoding.Strict()
	id, err := enc.DecodeString(row.ID)
	if err != nil || len(id) == 0 || len(id) > 1023 || enc.EncodeToString(id) != row.ID || row.ID != record.ID || record.UserHandle != enc.EncodeToString([]byte(q.a.handle)) || record.Type != "public-key" {
		return errors.New("passkey identity mismatch")
	}
	public, err := enc.DecodeString(record.PublicKey)
	if err != nil || !supportedPHPKey(public) {
		return errors.New("unsupported passkey public key")
	}
	guid, err := hex.DecodeString(strings.ReplaceAll(record.AAGUID, "-", ""))
	if err != nil || len(guid) != 16 || record.Counter == nil || record.BackupStatus && !record.BackupEligible || row.Name != nil && !validIdentifier(*row.Name) {
		return errors.New("invalid passkey metadata")
	}
	c := webauthn.Credential{ID: id, PublicKey: public, Transport: record.Transports, AttestationType: record.AttestationType,
		Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: record.UVInitialized, BackupEligible: record.BackupEligible, BackupState: record.BackupStatus},
		Authenticator: webauthn.Authenticator{AAGUID: guid, SignCount: max(*record.Counter, row.SignCount)}}
	key := passkeyRecord(&c, row.ID)
	sealed, err := q.sealCredential(&c, row.ID)
	if err != nil {
		return err
	}
	key.UserID, key.Name, key.Created, key.LastUsed, key.Credential = q.a.id, row.Name, &row.Created, row.LastUsed, sealed
	stored, err := q.cfg.Passkeys.Store(q.tx.ctx, key)
	if err != nil {
		return importFailure(err)
	}
	if !stored {
		return errors.New("duplicate passkey")
	}
	return nil
}
