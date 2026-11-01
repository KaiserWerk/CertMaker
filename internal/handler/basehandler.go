package handler

import (
	"encoding/json"
	"net/http"

	"github.com/KaiserWerk/CertMaker/internal/certmaker"
	"github.com/KaiserWerk/CertMaker/internal/configuration"
	"github.com/KaiserWerk/CertMaker/internal/cron"
	"github.com/KaiserWerk/CertMaker/internal/dbservice"

	"github.com/KaiserWerk/sessionstore"
	"github.com/sirupsen/logrus"
)

type BaseHandler struct {
	Config    *configuration.AppConfig
	Logger    *logrus.Entry
	DBSvc     *dbservice.DBService
	SessMgr   *sessionstore.SessionManager
	CronSvc   *cron.Cron
	Client    *http.Client
	Certmaker *certmaker.CertMaker
}

func (bh *BaseHandler) ContextLogger(context string) *logrus.Entry {
	return bh.Logger.WithField("context", context)
}

func jsonResponse(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
