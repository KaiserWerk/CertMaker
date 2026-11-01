package entity

import (
	"database/sql"

	"gorm.io/gorm"
)

// CertInfo represents the information saved in the database about a single generated certificate
type CertInfo struct {
	gorm.Model
	IssuerID       uint
	CreatedForUser uint
	SerialNumber   int64 `gorm:"index:,unique"`
	FromCSR        bool
	ViaAPI         bool `gorm:"default:0"`
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	Revoked        bool `gorm:"default:0"`
	RevokedAt      sql.NullTime
}
