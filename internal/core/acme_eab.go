package core

import (
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

const acmeEABDDL = `CREATE TABLE acme_external_bindings(provider TEXT PRIMARY KEY CHECK(provider='zerossl'),credential_cipher BLOB NOT NULL,updated_at TEXT NOT NULL)`

func (s *Store) migrateACMEEAB() error {
	return MigrateACMEExternalBindings(s.DB, Now())
}

// The same fixed migration can project a private recovery snapshot. No key is
// decrypted, inferred or rewritten; the supplied original migration time binds
// its receipt, as with the other exact recovery schema migrations.
func MigrateACMEExternalBindings(db *sql.DB, at string) error {
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		return err
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var prior, n int
	if e = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=67`).Scan(&prior); e != nil || prior != 1 {
		return errors.New("CA绑定迁移缺少原67结构")
	}
	if e = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=68`).Scan(&n); e != nil {
		return e
	}
	if n == 0 {
		if _, e = tx.Exec(acmeEABDDL); e != nil {
			return e
		}
		if _, e = tx.Exec(`INSERT INTO schema_migrations VALUES(68,?)`, at); e != nil {
			return e
		}
	}
	var ddl string
	if e = tx.QueryRow(`SELECT sql FROM sqlite_master WHERE name='acme_external_bindings'`).Scan(&ddl); e != nil || ddl != acmeEABDDL {
		return errors.New("CA绑定结构不可核对")
	}
	return tx.Commit()
}

type acmeEABCredential struct {
	KeyID   string `json:"key_id"`
	HMACKey string `json:"hmac_key"`
}
type acmeEABState struct {
	Configured bool   `json:"configured"`
	Registered bool   `json:"registered"`
	Revision   string `json:"revision"`
}
type acmeEABReader interface{ QueryRow(string, ...any) *sql.Row }

func decodeACMEEAB(in acmeEABCredential) (*acme.ExternalAccountBinding, error) {
	if len(in.KeyID) < 1 || len(in.KeyID) > 512 {
		return nil, errors.New("EAB Key ID 无效")
	}
	for _, c := range in.KeyID {
		if c < 33 || c > 126 {
			return nil, errors.New("EAB Key ID 无效")
		}
	}
	if len(in.HMACKey) < 22 || len(in.HMACKey) > 172 || strings.ContainsAny(in.HMACKey, "\r\n\t ") {
		return nil, errors.New("EAB HMAC Key 必须为有效的 Base64URL 密钥")
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(in.HMACKey)
	if e != nil {
		b, e = base64.URLEncoding.Strict().DecodeString(in.HMACKey)
	}
	if e != nil || len(b) < 16 || len(b) > 128 {
		return nil, errors.New("EAB HMAC Key 必须为有效的 Base64URL 密钥")
	}
	return &acme.ExternalAccountBinding{KID: in.KeyID, Key: b}, nil
}

func readACMEEABState(q acmeEABReader, provider string) (acmeEABState, []byte, error) {
	var state acmeEABState
	var cipher []byte
	var accountURL string
	e := q.QueryRow(`SELECT account_url FROM acme_accounts WHERE provider=?`, provider).Scan(&accountURL)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return state, nil, e
	}
	state.Registered = accountURL != ""
	e = q.QueryRow(`SELECT credential_cipher FROM acme_external_bindings WHERE provider=?`, provider).Scan(&cipher)
	if errors.Is(e, sql.ErrNoRows) {
		return state, nil, nil
	}
	if e != nil {
		return state, nil, e
	}
	if len(cipher) < 28 || len(cipher) > 2048 {
		return state, nil, errors.New("EAB 配置不可读取")
	}
	state.Configured = true
	state.Revision = Hash(string(cipher))
	return state, cipher, nil
}

func (s *Store) decryptedACMEEAB(provider string, cipher []byte) (*acme.ExternalAccountBinding, error) {
	raw, e := decryptCredential(s.encryptionKey, "panel-acme-eab:"+provider, cipher)
	if e != nil {
		return nil, errors.New("EAB 配置无法解密")
	}
	var in acmeEABCredential
	if json.Unmarshal(raw, &in) != nil {
		return nil, errors.New("EAB 配置不可读取")
	}
	return decodeACMEEAB(in)
}

func (s *Store) acmeRegistrationBinding(q acmeEABReader, p ACMEProvider) (*acme.ExternalAccountBinding, error) {
	if !p.EABRequired {
		return nil, nil
	}
	if p.ID != "zerossl" {
		return nil, errors.New("此 CA 要求尚未支持的账户绑定")
	}
	state, cipher, e := readACMEEABState(q, p.ID)
	if e != nil {
		return nil, e
	}
	if state.Registered {
		return nil, nil
	}
	if !state.Configured {
		return nil, errors.New("请先配置 ZeroSSL EAB 凭据")
	}
	return s.decryptedACMEEAB(p.ID, cipher)
}

// This local credential operation never registers an external CA account and
// never accepts CA terms. The key is not part of any persistent browser order.
func (s *Store) saveACMEEAB(provider, expected string, in acmeEABCredential, actor string) (acmeEABState, error) {
	var empty acmeEABState
	if provider != "zerossl" {
		return empty, errors.New("此 CA 不支持 EAB 配置")
	}
	binding, e := decodeACMEEAB(in)
	if e != nil {
		return empty, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	state, cipher, e := readACMEEABState(tx, provider)
	if e != nil {
		return empty, e
	}
	if state.Configured {
		old, e := s.decryptedACMEEAB(provider, cipher)
		if e != nil {
			return empty, e
		}
		if old.KID == binding.KID && subtle.ConstantTimeCompare(old.Key, binding.Key) == 1 {
			return state, nil
		}
	}
	if state.Registered {
		return empty, errors.New("此 CA 账户已登记，不能替换原绑定")
	}
	if state.Revision != expected {
		return empty, errors.New("EAB 配置已变化，请重新读取")
	}
	var active int
	if e = tx.QueryRow(`SELECT count(*) FROM acme_orders o JOIN acme_accounts a ON a.id=o.account_id WHERE a.provider=? AND o.state IN ('queued','running')`, provider).Scan(&active); e != nil {
		return empty, e
	}
	if active != 0 {
		return empty, errors.New("请等待原证书订单结束后修改绑定")
	}
	raw, _ := json.Marshal(in)
	cipher, e = encryptCredential(s.encryptionKey, "panel-acme-eab:"+provider, raw)
	if e != nil {
		return empty, e
	}
	if _, e = tx.Exec(`INSERT INTO acme_external_bindings VALUES(?,?,?) ON CONFLICT(provider) DO UPDATE SET credential_cipher=excluded.credential_cipher,updated_at=excluded.updated_at`, provider, cipher, Now()); e != nil {
		return empty, e
	}
	if _, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'acme.eab.configure',?,'saved',?)`, actor, provider, Now()); e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return acmeEABState{Configured: true, Revision: Hash(string(cipher))}, nil
}

func (a *Server) acmeEABRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/acme/providers/{id}/eab", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if r.PathValue("id") != "zerossl" {
			fail(w, 400, "此 CA 不支持 EAB 配置")
			return
		}
		state, _, e := readACMEEABState(a.Store.DB, r.PathValue("id"))
		if e != nil {
			fail(w, 409, "EAB 配置不可读取")
			return
		}
		send(w, 200, state)
	}))
	m.HandleFunc("POST /api/acme/providers/{id}/eab", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			KeyID    string `json:"key_id"`
			HMACKey  string `json:"hmac_key"`
			Expected string `json:"expected_revision"`
		}
		if !decode(w, r, &in) {
			return
		}
		state, e := a.Store.saveACMEEAB(r.PathValue("id"), in.Expected, acmeEABCredential{KeyID: in.KeyID, HMACKey: in.HMACKey}, u.Username)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 200, state)
	}))
}
