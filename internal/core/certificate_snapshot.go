package core

import (
	"database/sql"
	"errors"
)

// Reads an authenticated snapshot connection without migrations or writes.
// The caller must authenticate the snapshot/key pair; key material is returned
// only for a private recovery writer, never for a report or log.
func SnapshotCertificateMaterial(db *sql.DB, key []byte, id string) (CertificateMaterial, error) {
	if db == nil || len(key) != 32 || !ValidID(id) {
		return CertificateMaterial{}, errors.New("invalid certificate snapshot identity or key")
	}
	return (&Store{DB: db, encryptionKey: key}).CertificateMaterial(id)
}
