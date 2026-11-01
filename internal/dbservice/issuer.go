package dbservice

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/KaiserWerk/CertMaker/internal/entity"
)

// GetAllIssuers fetches all available issuers (root and intermediates)
func (ds *DBService) GetAllIssuers() ([]*entity.Issuer, error) {
	issuers := make([]*entity.Issuer, 0)
	result := ds.db.Find(&issuers)
	var err error
	roots := make([]*entity.Issuer, 0)
	for _, issuer := range issuers {

		issuer.Certificate, err = loadCertificateFromPEM(issuer.CertificatePEM)
		if err != nil {
			return nil, err
		}

		issuer.PrivateKey, err = loadPrivateKeyFromPEM(issuer.PrivateKeyPEM)
		if err != nil {
			return nil, err
		}
		if issuer.ParentIssuerID == 0 {
			roots = append(roots, issuer)
		}
	}

	for _, root := range roots {
		for _, issuer := range issuers {
			if issuer.ParentIssuerID == root.ID {
				root.Intermediates = append(root.Intermediates, issuer)
			}
		}
	}

	return roots, result.Error
}

// FindIssuer finds an issuer by the supplied criteria
func (ds *DBService) FindIssuer(cond string, args ...interface{}) (*entity.Issuer, error) {
	var issuer entity.Issuer
	result := ds.db.Where(cond, args).Find(&issuer)
	if result.Error != nil {
		return nil, result.Error
	}

	if result.RowsAffected == 0 {
		return nil, fmt.Errorf("no issuer found")
	}

	var err error
	issuer.Certificate, err = loadCertificateFromPEM(issuer.CertificatePEM)
	if err != nil {
		return nil, err
	}

	issuer.PrivateKey, err = loadPrivateKeyFromPEM(issuer.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	// also read intermediates
	issuer.Intermediates = make([]*entity.Issuer, 0)
	result = ds.db.Where("parent_issuer_id = ?", issuer.ID).Find(&issuer.Intermediates)

	return &issuer, result.Error
}

func (ds *DBService) IssuerExists(id any) bool {
	result := ds.db.Exec("SELECT exists (SELECT id FROM issuer WHERE id = ?)", id)
	return result.Error == nil
}

// AddIssuer creates a new issuer entry in the database
func (ds *DBService) AddIssuer(issuer *entity.Issuer) error {
	res := ds.db.Create(issuer)
	return res.Error
}

// UpdateIssuer updates an issuer entry in the database using the ID from the struct with the values
// from the struct
func (ds *DBService) UpdateIssuer(issuer *entity.Issuer) error {
	res := ds.db.Save(issuer)
	return res.Error
}

// DeleteIssuer deletes a given issuer from the database
func (ds *DBService) DeleteIssuer(issuer *entity.Issuer) error {
	res := ds.db.Unscoped().Delete(issuer)
	return res.Error
}

func loadCertificateFromPEM(pemData []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func loadPrivateKeyFromPEM(pemData []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemData)
	if block == nil || (block.Type != "PRIVATE KEY" && block.Type != "EC PRIVATE KEY" && block.Type != "RSA PRIVATE KEY") {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return privKey.(crypto.Signer), nil
}
