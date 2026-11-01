package handler

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/KaiserWerk/CertMaker/internal/certmaker"
	"github.com/KaiserWerk/CertMaker/internal/challenges"
	"github.com/KaiserWerk/CertMaker/internal/entity"
	"github.com/KaiserWerk/CertMaker/internal/global"
	"github.com/KaiserWerk/CertMaker/internal/helper"
	"github.com/KaiserWerk/CertMaker/internal/ocsputil"
	"github.com/KaiserWerk/CertMaker/internal/security"

	"github.com/gorilla/mux"
	"golang.org/x/crypto/ocsp"
)

// APIRequestCertificateWithSimpleRequestHandler handles a client's SimpleRequest,
// generates a new certificate and private key for the client and creates challenges, if enabled
func (bh *BaseHandler) APIRequestCertificateWithSimpleRequestHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var (
		logger = bh.ContextLogger("api")
		user   = r.Context().Value("user").(*entity.User)
	)

	srMode := bh.DBSvc.GetSetting(global.SettingEnableSimpleRequestMode)
	if srMode != "true" {
		logger.Debug("simple mode is not enabled")
		w.WriteHeader(http.StatusNotImplemented)
		return
	}

	var b bytes.Buffer
	_, err := io.Copy(&b, r.Body)
	if err != nil {
		logger.Infof("could not read request body: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var certRequest entity.SimpleRequest
	err = json.Unmarshal(b.Bytes(), &certRequest)
	if err != nil {
		logger.Infof("error parsing certificate request: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if certRequest.Validity > global.CertificateMaxValidity {
		certRequest.Validity = global.CertificateMaxValidity
	}
	if certRequest.Validity < global.CertificateMinValidity {
		certRequest.Validity = global.CertificateMinValidity
	}

	ri := entity.RequestInfo{
		CreatedFor:         user.ID,
		SimpleRequestBytes: b.Bytes(),
		Status:             "accepted",
	}
	if err = bh.DBSvc.AddRequestInfo(&ri); err != nil {
		logger.Infof("error inserting request info: %s\n", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var domainsToCheck []string
	for _, d := range certRequest.Domains {
		if helper.StringSliceContains(global.DNSNamesToSkip, d) {
			continue
		}
		domainsToCheck = append(domainsToCheck, d)
	}

	// set up response
	response := entity.CertificateResponse{}

	var hasChallenge bool
	if len(domainsToCheck) > 0 {
		if httpChallengeEnabled := bh.DBSvc.GetSetting(global.SettingEnableHTTP01Challenge); httpChallengeEnabled == "true" {
			hasChallenge = true
			ch := &entity.Challenge{
				CreatedFor:    user.ID,
				RequestInfoID: ri.ID,
				ChallengeID:   fmt.Sprintf("%d-%s", user.ID, security.GenerateToken(20, "chid")),
				ChallengeType: "http-01",
				ValidUntil:    time.Now().Add(global.DefaultChallengeValidity),
				Token:         security.GenerateToken(80, "ch"),
			}
			if err = bh.DBSvc.AddChallenge(ch); err != nil {
				logger.Infof("error inserting challenge: %s\n", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			response.Challenges = append(response.Challenges, entity.ChallengeResponse{
				ChallengeType:  ch.ChallengeType,
				ChallengeID:    ch.ChallengeID,
				ChallengeToken: ch.Token,
				ValidUntil:     ch.ValidUntil.Format(time.RFC3339),
			})
		}
		// only allow DNS-01 challenge if no IPs are requested.
		// Those cannot be validated via DNS.
		if dnsChallengeEnabled := bh.DBSvc.GetSetting(global.SettingEnableDNS01Challenge); dnsChallengeEnabled == "true" && len(certRequest.IPs) == 0 {
			hasChallenge = true
			ch := &entity.Challenge{
				CreatedFor:    user.ID,
				RequestInfoID: ri.ID,
				ChallengeID:   fmt.Sprintf("%d-%s", user.ID, security.GenerateToken(20, "chid")),
				ChallengeType: "dns-01",
				ValidUntil:    time.Now().Add(global.DefaultChallengeValidity),
				Token:         security.GenerateToken(80, "ch"),
			}
			if err = bh.DBSvc.AddChallenge(ch); err != nil {
				logger.Infof("error inserting challenge: %s\n", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			response.Challenges = append(response.Challenges, entity.ChallengeResponse{
				ChallengeType:  ch.ChallengeType,
				ChallengeID:    ch.ChallengeID,
				ChallengeToken: ch.Token,
				ValidUntil:     ch.ValidUntil.Format(time.RFC3339),
			})
		}
	}

	if hasChallenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		err = json.NewEncoder(w).Encode(response)
		if err != nil {
			logger.Infof("could not encode response: %s", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		return
	}

	apiKey := r.Context().Value("apiKey").(*entity.APIKey)
	if apiKey == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// get the issuer from the context header
	issuer, err := bh.DBSvc.FindIssuer("id = ?", apiKey.IssuerID)
	if err != nil {
		logger.Debug("could not find issuer by context: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	certData, keyData, sn, err := bh.Certmaker.CertificateAndPrivateKeyFromSimpleRequest(issuer, certRequest)
	if err != nil {
		logger.Errorf("error generating key + certificate: %s\n", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	ci := entity.CertInfo{
		IssuerID:       issuer.ID,
		CreatedForUser: user.ID,
		SerialNumber:   sn,
		FromCSR:        false,
		Revoked:        false,
		ViaAPI:         true,
		CertificatePEM: certData,
		PrivateKeyPEM:  keyData,
	}

	if err = bh.DBSvc.AddCertInfo(&ci); err != nil {
		logger.Errorf("could not insert cert info into DB: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	response.CertificatePEM = certData
	response.PrivateKeyPEM = keyData

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		logger.Infof("could not encode response: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

// APIRequestCertificateWithCSRHandler handles a client's CSR for a new certificate,
// generates a new certificate for the client and creates challenges, if enabled
func (bh *BaseHandler) APIRequestCertificateWithCSRHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var (
		logger = bh.ContextLogger("api")
		err    error
		user   = r.Context().Value("user").(*entity.User)
	)

	response := entity.CertificateResponse{}

	csrMode := bh.DBSvc.GetSetting(global.SettingEnableCSRRequestMode)
	if csrMode != "true" {
		w.WriteHeader(http.StatusNotImplemented)
		response.Error = "CSR mode is not enabled on this instance"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	csrBytes, err := io.ReadAll(r.Body)
	if err != nil {
		logger.Debugf("could not read request body: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		response.Error = "could not read request body"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	pemBlock, _ := pem.Decode(csrBytes)
	if pemBlock == nil || pemBlock.Type != "CERTIFICATE REQUEST" {
		logger.Debug("could not decode PEM block containing CSR")
		w.WriteHeader(http.StatusBadRequest)
		response.Error = "could not decode PEM block containing CSR"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	csr, err := x509.ParseCertificateRequest(pemBlock.Bytes)
	if err != nil {
		logger.Debugf("could not parse certificate signing request: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		response.Error = "could not parse request body"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	ri := entity.RequestInfo{
		CreatedFor: user.ID,
		CsrBytes:   pemBlock.Bytes,
		Status:     global.RequestInfoStatusAccepted,
	}

	if err = bh.DBSvc.AddRequestInfo(&ri); err != nil {
		logger.Infof("error inserting request info: %s\n", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		response.Error = "internal server error"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	var domainsToCheck []string
	for _, d := range csr.DNSNames {
		if helper.StringSliceContains(global.DNSNamesToSkip, d) {
			continue
		}
		domainsToCheck = append(domainsToCheck, d)
	}

	var hasChallenge bool
	if len(domainsToCheck) > 0 {
		challengeID := fmt.Sprintf("%d-%s", user.ID, security.GenerateToken(20, "chid"))
		expectedToken := security.GenerateToken(80, "ch")
		if httpChallengeEnabled := bh.DBSvc.GetSetting(global.SettingEnableHTTP01Challenge); httpChallengeEnabled == "true" {
			hasChallenge = true
			ch := &entity.Challenge{
				CreatedFor:    user.ID,
				RequestInfoID: ri.ID,
				ChallengeID:   challengeID,
				ChallengeType: "http-01",
				ValidUntil:    time.Now().Add(global.DefaultChallengeValidity),
				Token:         expectedToken,
			}
			if err = bh.DBSvc.AddChallenge(ch); err != nil {
				logger.Infof("error inserting challenge: %s\n", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				response.Error = "internal server error"
				_ = json.NewEncoder(w).Encode(response)
				return
			}
			response.Challenges = append(response.Challenges, entity.ChallengeResponse{
				ChallengeType:  ch.ChallengeType,
				ChallengeID:    ch.ChallengeID,
				ChallengeToken: ch.Token,
				ValidUntil:     ch.ValidUntil.Format(time.RFC3339),
			})
		}
		if dnsChallengeEnabled := bh.DBSvc.GetSetting(global.SettingEnableDNS01Challenge); dnsChallengeEnabled == "true" {
			hasChallenge = true
			ch := &entity.Challenge{
				CreatedFor:    user.ID,
				RequestInfoID: ri.ID,
				ChallengeID:   challengeID,
				ChallengeType: "dns-01",
				ValidUntil:    time.Now().Add(global.DefaultChallengeValidity),
				Token:         expectedToken,
			}
			if err = bh.DBSvc.AddChallenge(ch); err != nil {
				logger.Infof("error inserting challenge: %s\n", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				response.Error = "internal server error"
				_ = json.NewEncoder(w).Encode(response)
				return
			}
			response.Challenges = append(response.Challenges, entity.ChallengeResponse{
				ChallengeType:  ch.ChallengeType,
				ChallengeID:    ch.ChallengeID,
				ChallengeToken: ch.Token,
				ValidUntil:     ch.ValidUntil.Format(time.RFC3339),
			})
		}

	}

	if hasChallenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	// no challenge, issue certificate right away
	apiKey := r.Context().Value("apiKey").(*entity.APIKey)
	if apiKey == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	issuer, err := bh.DBSvc.FindIssuer("id = ?", apiKey.IssuerID)
	if err != nil {
		logger.Debug("could not find issuer by context: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	validityRaw := r.Header.Get("X-Validity")
	if validityRaw == "" {
		validityRaw = "168h" // 7 days
	}
	validity, err := time.ParseDuration(validityRaw)
	if err != nil {
		logger.Debugf("invalid X-Validity header: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	certBytes, sn, err := bh.Certmaker.CertificateFromCSR(issuer, csr, validity)
	if err != nil {
		logger.Errorf("error generating certificate: %s\n", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		response.Error = "internal server error"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	ci := &entity.CertInfo{
		SerialNumber:   sn,
		FromCSR:        true,
		CreatedForUser: user.ID,
		Revoked:        false,
		CertificatePEM: certBytes,
	}
	err = bh.DBSvc.AddCertInfo(ci)
	if err != nil {
		logger.Errorf("could not insert cert info into DB: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		response.Error = "internal server error"
		_ = json.NewEncoder(w).Encode(response)
		return
	}

	response.CertificatePEM = certBytes

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	_ = json.NewEncoder(w).Encode(response)
}

// APIOCSPRequestHandler responds to OCSP requests with the revocation status of the certificate
// in question
func (bh *BaseHandler) APIOCSPRequestHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var (
		err    error
		logger = bh.ContextLogger("api")
		vars   = mux.Vars(r)
	)

	// handle content type headers
	w.Header().Set("Content-Type", "application/ocsp-response")
	if r.Header.Get("Content-Type") != "application/ocsp-request" {
		logger.Debug("incorrect content type header: " + r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var requestData []byte
	switch r.Method {
	case http.MethodPost:
		requestData, err = io.ReadAll(r.Body)
		if err != nil {
			logger.Debugf("could not read request body: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
	case http.MethodGet:
		requestData, err = base64.StdEncoding.DecodeString(vars["base64"])
		if err != nil {
			logger.Debugf("could not base64 decode: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}

	ocspReq, err := ocsp.ParseRequest(requestData)
	if err != nil {
		logger.Debug("could not parse OCSP Request: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	issuers, err := bh.DBSvc.GetAllIssuers()
	if err != nil {
		logger.Debug("could not find issuers: " + err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var correctIssuer *entity.Issuer
	for _, issuer := range issuers {
		ok, err := certmaker.MatchesIssuer(ocspReq, issuer.Certificate)
		if err != nil {
			logger.Debug("error matching issuer: " + err.Error())
			continue
		}
		if ok {
			correctIssuer = issuer
			break
		}
	}
	if correctIssuer == nil {
		logger.Debug("could not find issuer for certificate")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	status := ocsp.Good
	ci, err := bh.DBSvc.FindCertInfo("serial_number = ?", ocspReq.SerialNumber.Int64())
	if err != nil {
		responseTemplate := ocsp.Response{
			Status:           status,
			SerialNumber:     ocspReq.SerialNumber,
			ThisUpdate:       time.Now().Add(1 * time.Hour).UTC(),
			NextUpdate:       time.Now().Add(1 * time.Hour).UTC(),
			RevocationReason: ocsp.Unspecified,
			IssuerHash:       crypto.SHA512,
		}
		resp, err := ocsp.CreateResponse(correctIssuer.Certificate, correctIssuer.Certificate, responseTemplate, correctIssuer.PrivateKey)
		if err != nil {
			logger.Errorf("could not create and sign OCSP response: %s", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		logger.Debug("could not find cert info: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		w.Write(resp)
		return
	}

	responseTemplate := ocsp.Response{
		Status:           status,
		SerialNumber:     ocspReq.SerialNumber,
		ThisUpdate:       time.Now().Add(1 * time.Hour).UTC(),
		NextUpdate:       time.Now().Add(1 * time.Hour).UTC(), // adding 1 hour after the current date. This ocsp library sets the default date to epoch which makes ocsp clients freak out.
		RevocationReason: ocsp.Unspecified,
		IssuerHash:       crypto.SHA512,
	}

	if ci.Revoked {
		status = ocsp.Revoked
		revokedAt := time.Now()
		if ci.RevokedAt.Valid {
			revokedAt = ci.RevokedAt.Time
		}
		responseTemplate.RevokedAt = revokedAt
	}

	// maybe add nonce extension back in the future?
	nonce, err := ocsputil.ExtractNonceFromRequestDER(requestData)
	if err != nil {
		logger.Errorf("could not extract nonce from OCSP request: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if nonce != nil {
		nonceExt := pkix.Extension{
			Id: ocsputil.OidOCSPNonce,
			Value: ocsputil.MustASN1Marshal(asn1.RawValue{
				Tag:   asn1.TagOctetString,
				Class: asn1.ClassUniversal,
				Bytes: nonce,
			}),
		}
		responseTemplate.ExtraExtensions = []pkix.Extension{nonceExt}
	}

	//
	resp, err := ocsp.CreateResponse(correctIssuer.Certificate, correctIssuer.Certificate, responseTemplate, correctIssuer.PrivateKey)
	if err != nil {
		logger.Errorf("could not create and sign OCSP response: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	_, _ = w.Write(resp)
}

// APISolveHTTP01ChallengeHandler handles solving the challenges created for certificate request
func (bh *BaseHandler) APISolveHTTP01ChallengeHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var (
		logger = bh.ContextLogger("api")
		vars   = mux.Vars(r)
	)

	var request entity.HTTP01ChallengeRequest
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		logger.Errorf("could not decode request body: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var response entity.CertificateResponse

	// fetch challenge info from DB
	challenge, err := bh.DBSvc.FindChallenge("challenge_id = ?", vars["challengeID"])
	if err != nil {
		if err == sql.ErrNoRows {
			logger.Debugf("no challenge found for challenge ID %s", vars["challengeID"])
			w.WriteHeader(http.StatusNotFound)
			return
		}
		logger.Errorf("could not query challenge: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// check if challenge type matches
	if challenge.ChallengeType != "http-01" {
		logger.Debugf("challenge type is not http-01: %s", challenge.ChallengeType)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// get requestInfo for challenge
	requestInfo, err := bh.DBSvc.GetRequestInfo(challenge.RequestInfoID)
	if err != nil {
		logger.Errorf("could not get request info for ID %v: %s", challenge.RequestInfoID, err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var (
		domains, ips  []string
		fromCSR       = requestInfo.CsrBytes != nil
		csr           *x509.CertificateRequest
		simpleRequest entity.SimpleRequest
	)

	if fromCSR {
		// determine DNS names and IPs from CSR
		csr, err = x509.ParseCertificateRequest(requestInfo.CsrBytes)
		if err != nil {
			logger.Errorf("could not parse CSR: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		domains = append(domains, csr.DNSNames...)
		for _, ip := range csr.IPAddresses {
			ips = append(ips, ip.To4().String())
		}
	} else {
		err = json.Unmarshal(requestInfo.SimpleRequestBytes, &simpleRequest)
		if err != nil {
			logger.Errorf("could not unmarshal simple request: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		domains = simpleRequest.Domains
		ips = simpleRequest.IPs
	}

	// check well-known path for every domain
	for _, domain := range domains {
		if domain == "" {
			continue
		}

		if helper.StringSliceContains(global.DNSNamesToSkip, domain) {
			continue
		}

		ok, err := challenges.CheckHTTP01Challenge(bh.Client, domain, request.ChallengePort, challenge.Token)
		if err != nil {
			response.Error = fmt.Sprintf("failed HTTP-01 validation for domain %s: %s", domain, err.Error())
			w.WriteHeader(http.StatusBadRequest)
			err = json.NewEncoder(w).Encode(response)
			if err != nil {
				logger.Infof("could not encode response: %s", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			return
		}

		if !ok {
			response.Error = fmt.Sprintf("failed HTTP-01 validation for domain %s", domain)
			w.WriteHeader(http.StatusBadRequest)
			err = json.NewEncoder(w).Encode(response)
			if err != nil {
				logger.Infof("could not encode response: %s", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			return
		}
		logger.Debugf("HTTP-01 validation successful for domain %s", domain)
	}

	// check well known path for every IP
	for _, ip := range ips {
		if ip == "" {
			continue
		}

		if helper.StringSliceContains(global.IPsToSkip, ip) {
			continue
		}

		ok, err := challenges.CheckHTTP01Challenge(bh.Client, ip, request.ChallengePort, challenge.Token)
		if err != nil {
			response.Error = fmt.Sprintf("failed HTTP-01 validation for IP %s: %s", ip, err.Error())
			w.WriteHeader(http.StatusBadRequest)
			err = json.NewEncoder(w).Encode(response)
			if err != nil {
				logger.Infof("could not encode response: %s", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			return
		}

		if !ok {
			response.Error = fmt.Sprintf("failed HTTP-01 validation for IP %s", ip)
			w.WriteHeader(http.StatusBadRequest)
			err = json.NewEncoder(w).Encode(response)
			if err != nil {
				logger.Infof("could not encode response: %s", err.Error())
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			return
		}
		logger.Debugf("HTTP-01 validation successful for IP %s", ip)
	}

	// from here on, we know that the challenge was successful for all domains and IPs
	// that means we can issue the certificate

	apiKey := r.Context().Value("apiKey").(*entity.APIKey)
	if apiKey == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	issuer, err := bh.DBSvc.FindIssuer("id = ?", apiKey.IssuerID)
	if err != nil {
		logger.Debug("could not find issuer by context: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	validityRaw := r.Header.Get("X-Validity")
	validity, err := time.ParseDuration(validityRaw)
	if err != nil {
		logger.Debugf("invalid X-Validity header: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var (
		certData, keyData []byte
		sn                int64
	)
	if fromCSR {
		// issue certificate from CSR
		certData, sn, err = bh.Certmaker.CertificateFromCSR(issuer, csr, validity)
		if err != nil {
			logger.Errorf("error generating certificate from CSR: %s\n", err.Error())
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
	} else {
		certData, keyData, sn, err = bh.Certmaker.CertificateAndPrivateKeyFromSimpleRequest(issuer, simpleRequest)
		if err != nil {
			logger.Errorf("error generating key + certificate: %s\n", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}

	// update the request info status to "issued"
	requestInfo.Status = "issued"
	err = bh.DBSvc.UpdateRequestInfo(requestInfo)
	if err != nil {
		logger.Errorf("could not update request info status: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// store certificate info in DB
	ci := entity.CertInfo{
		SerialNumber:   sn,
		FromCSR:        fromCSR,
		CreatedForUser: challenge.CreatedFor,
		Revoked:        false,
	}

	err = bh.DBSvc.AddCertInfo(&ci)
	if err != nil {
		logger.Errorf("could not insert cert info into DB: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// set up response
	response.CertificatePEM = certData
	if !fromCSR {
		response.PrivateKeyPEM = keyData
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		logger.Infof("could not encode response: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

func (bh *BaseHandler) APISolveDNS01ChallengeHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var (
		logger = bh.ContextLogger("api")
		vars   = mux.Vars(r)
	)

	var response entity.CertificateResponse

	// fetch challenge info from DB
	challenge, err := bh.DBSvc.FindChallenge("challenge_id = ?", vars["challengeID"])
	if err != nil {
		if err == sql.ErrNoRows {
			logger.Debugf("no challenge found for challenge ID %s", vars["challengeID"])
			w.WriteHeader(http.StatusNotFound)
			return
		}
		logger.Errorf("could not query challenge: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// check if challenge type matches
	if challenge.ChallengeType != "dns-01" {
		logger.Debugf("challenge type is not dns-01: %s", challenge.ChallengeType)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// get requestInfo for challenge
	requestInfo, err := bh.DBSvc.GetRequestInfo(challenge.RequestInfoID)
	if err != nil {
		logger.Errorf("could not get request info for ID %v: %s", challenge.RequestInfoID, err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var (
		domains       []string
		fromCSR       = requestInfo.CsrBytes != nil
		csr           *x509.CertificateRequest
		simpleRequest entity.SimpleRequest
	)

	if fromCSR {
		// determine DNS names and IPs from CSR
		csr, err = x509.ParseCertificateRequest(requestInfo.CsrBytes)
		if err != nil {
			logger.Errorf("could not parse CSR: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		domains = append(domains, csr.DNSNames...)
	} else {
		err = json.Unmarshal(requestInfo.SimpleRequestBytes, &simpleRequest)
		if err != nil {
			logger.Errorf("could not unmarshal simple request: %s", err.Error())
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		domains = simpleRequest.Domains
	}

	// check well known path for every domain
	for _, domain := range domains {
		if domain == "" {
			continue
		}

		if helper.StringSliceContains(global.DNSNamesToSkip, domain) {
			continue
		}

		ok, err := challenges.CheckDNS01Challenge(domain, challenge.Token)
		if err != nil {
			response.Error = fmt.Sprintf("error checking domain %s: %s", domain, err.Error())
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(response)
			return
		}

		if !ok {
			response.Error = fmt.Sprintf("DNS check of TXT record for %s%s did not match expected token", global.DNS01ChallengeSubdomain, domain)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(response)
			return
		}
	}

	// from here on, we know that the challenge was successful for all domains
	// that means we can issue the certificate

	apiKey := r.Context().Value("apiKey").(*entity.APIKey)
	if apiKey == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	issuer, err := bh.DBSvc.FindIssuer("id = ?", apiKey.IssuerID)
	if err != nil {
		logger.Debug("could not find issuer by context: " + err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	validityRaw := r.Header.Get("X-Validity")
	validity, err := time.ParseDuration(validityRaw)
	if err != nil {
		logger.Debugf("invalid X-Validity header: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var (
		certData, keyData []byte
		sn                int64
	)
	if fromCSR {
		// issue certificate from CSR
		certData, sn, err = bh.Certmaker.CertificateFromCSR(issuer, csr, validity)
		if err != nil {
			logger.Errorf("error generating certificate from CSR: %s\n", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	} else {
		certData, keyData, sn, err = bh.Certmaker.CertificateAndPrivateKeyFromSimpleRequest(issuer, simpleRequest)
		if err != nil {
			logger.Errorf("error generating key + certificate: %s\n", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}

	// update the request info status to "issued"
	requestInfo.Status = "issued"
	err = bh.DBSvc.UpdateRequestInfo(requestInfo)
	if err != nil {
		logger.Errorf("could not update request info status: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// store certificate info in DB
	certInfo := &entity.CertInfo{
		SerialNumber:   sn,
		FromCSR:        fromCSR,
		CreatedForUser: challenge.CreatedFor,
		Revoked:        false,
	}

	err = bh.DBSvc.AddCertInfo(certInfo)
	if err != nil {
		logger.Errorf("could not insert cert info into DB: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// set up response
	response.CertificatePEM = certData
	if !fromCSR {
		response.PrivateKeyPEM = keyData
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		logger.Infof("could not encode response: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

// APIRootCertificateDownloadHandler allows to programmatically obtain the root certificate
func (bh *BaseHandler) APIRootCertificateDownloadHandler(w http.ResponseWriter, r *http.Request) {

	defer r.Body.Close()
	var (
		vars        = mux.Vars(r)
		logger      = bh.ContextLogger("api")
		issuerIDRaw = vars["id"]
	)

	issuerID, err := strconv.ParseUint(issuerIDRaw, 10, 64)
	if err != nil {
		logger.WithField("error", err.Error()).Error("invalid issuer ID")
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	issuer, err := bh.DBSvc.FindIssuer("id = ?", issuerID)
	if err != nil {
		logger.WithField("error", err.Error()).Error("could not find issuer")
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", global.PEMContentType)
	w.Write(issuer.CertificatePEM)
}

// APIRevokeCertificateHandler allows a user to revoke a certificate what was issued to that user
func (bh *BaseHandler) APIRevokeCertificateHandler(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var (
		logger = bh.ContextLogger("api")
		u      = r.Context().Value("user").(*entity.User)
	)

	var revocationRequest entity.RevocationRequest
	err := json.NewDecoder(r.Body).Decode(&revocationRequest)
	if err != nil {
		logger.Debugf("could not decode request body: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	ci, err := bh.DBSvc.FindCertInfo("serial_number = ?", revocationRequest.SerialNumber)
	if err != nil {
		logger.Debugf("could not find certinfo: %s", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if ci.CreatedForUser != u.ID && !u.Admin {
		logger.Debugf("This certificate was not issued to the requesting user %d (%s)", u.ID, u.Username)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if ci.Revoked {
		logger.Debugf("certificate is already revoked")
		w.WriteHeader(http.StatusGone)
		return
	}

	ci.Revoked = true
	ci.RevokedAt = sql.NullTime{Time: time.Now(), Valid: true}

	err = bh.DBSvc.UpdateCertInfo(&ci)
	if err != nil {
		logger.Debugf("could not update certinfo: %s", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

// APIObtainCertificateHandler allows to actually download a certificate
// func (bh *BaseHandler) APIObtainCertificateHandler(w http.ResponseWriter, r *http.Request) {
// 	defer r.Body.Close()
// 	var (
// 		logger = bh.ContextLogger("api")
// 		id     = mux.Vars(r)["id"]
// 	)

// 	certID, err := strconv.ParseInt(id, 10, 64)
// 	if err != nil {
// 		logger.Debugf("ID is not numeric: %s", id)
// 		w.WriteHeader(http.StatusBadRequest)
// 		return
// 	}

// 	certBytes, err := certmaker.FindLeafCertificate(bh.Config.App.DataDir, certID)
// 	if err != nil {
// 		logger.Debugf("No certificate found for ID %s", id)
// 		w.WriteHeader(http.StatusNotFound)
// 		return
// 	}

// 	//w.Header().Set("Content-Disposition", "attachment; filename=\""+id+"-cert.pem\"")
// 	w.Header().Set("Content-Type", global.PEMContentType)
// 	_, err = w.Write(certBytes)
// 	if err != nil {
// 		logger.Error("could not write cert bytes: " + err.Error())
// 	}
// }

// APIObtainPrivateKeyHandler allows to actually download a private key
// func (bh *BaseHandler) APIObtainPrivateKeyHandler(w http.ResponseWriter, r *http.Request) {
// 	defer r.Body.Close()
// 	var (
// 		logger = bh.ContextLogger("api")
// 		vars   = mux.Vars(r)
// 		id     = vars["id"]
// 	)

// 	keyID, err := strconv.ParseInt(id, 10, 64)
// 	if err != nil {
// 		logger.Debugf("ID is not numeric: %s", id)
// 		w.WriteHeader(http.StatusBadRequest)
// 		return
// 	}

// 	keyBytes, err := certmaker.FindLeafPrivateKey(bh.Config.App.DataDir, keyID)
// 	if err != nil {
// 		logger.Debugf("No private key found for ID %s", id)
// 		w.WriteHeader(http.StatusNotFound)
// 		return
// 	}

// 	//w.Header().Set("Content-Disposition", "attachment; filename=\""+id+"-key.pem\"")
// 	w.Header().Set("Content-Type", global.PEMContentType)
// 	_, err = w.Write(keyBytes)
// 	if err != nil {
// 		logger.Error("could not write private key bytes: " + err.Error())
// 	}
// }
