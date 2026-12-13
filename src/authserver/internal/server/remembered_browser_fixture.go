//go:build !production

package server

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/core/routing"
	"github.com/leodip/goiabada/core/sessionstore"
)

// NewTestHandler builds a Server with the exact production middleware chain and route table using
// gate as its remembered-browser composition gate, and returns its HTTP handler alongside a
// teardown function that drains after-response jobs (#1172 decision 1).
//
// Excluded from production builds; normal server starts always go through NewServer, whose
// remembered-browser composition gate stays closed.
func NewTestHandler(
	database data.Database,
	sessionStore *sessionstore.ConditionalStore,
	dataCipher *encryption.DataCipher,
	cfg *config.Config,
	tokenProofs handlers.TokenProofs,
	gate rememberbrowser.Gate,
) (http.Handler, func() bool) {
	s := NewServer(routing.New(), database, sessionStore, dataCipher, nil, cfg, tokenProofs)
	s.rememberBrowserGate = gate
	s.registerRoutes()
	return s.router, s.stopBackgroundWork
}
