// Package server provides the web UI, its JSON API, and the agent API.
//
// It runs in one of two modes. Local mode (New) listens on a loopback address
// without sign-in, for one person on this machine. Network mode (NewNetwork)
// serves the dashboard over HTTPS to other machines, requires sign-in, and
// lets agents enroll and run scans.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"deaconguard/internal/agentapi"
	"deaconguard/internal/buildinfo"
	"deaconguard/internal/checks"
	"deaconguard/internal/lifecycle"
	"deaconguard/internal/local"
	"deaconguard/internal/sbom"
	"deaconguard/internal/store"
)

const maxRequestBytes = 64 << 10

// The report logo is the one larger upload.
const (
	logoPath            = "/api/settings/reports/logo"
	maxLogoRequestBytes = 300 << 10
)

type Server struct {
	runner *runner
	// diagnostics logs slow requests and what keeps the CPU busy.
	diagnostics *diagnostics
	// updates learns, once a day, whether a newer release is out.
	updates         *updateChecker
	stopDiagnostics context.CancelFunc
	agents          *agentHub
	// localAvailable reports why this machine cannot be scanned, if it cannot.
	localAvailable func() error
	ui             fs.FS
	handler        http.Handler
	// network is set in network mode; pin is the TLS certificate's public key
	// pin that enrollment tokens carry.
	network bool
	pin     string
	limiter *failureLimiter
	// passkeys holds the WebAuthn challenges waiting for the browser.
	passkeys passkeyChallenges
	// sso keeps the identity provider and sign-ins waiting for it.
	sso ssoState
	// scheduler runs scheduled scans once StartScheduler is called.
	scheduler *scheduler
	// notifier sends notifications once StartScheduler is called.
	notifier *notifier
	// images runs image scans once StartScheduler is called.
	images *imageScanner
	// netScans runs network scans once StartScheduler is called.
	netScans *networkScanner
	// agentHandler serves only the agent API, for a listener of its own;
	// agentPort is that listener's port, once SetAgentPort is called.
	agentHandler http.Handler
	agentPort    string
	logViews     logViews
}

// New builds the local-mode handler. ui holds the built web app; scan may be
// nil to use the real local scanner.
func New(ui fs.FS, scan scanFunc) (*Server, error) { return newServer(ui, scan, false, "") }

// NewNetwork builds the network-mode handler. pin is the public key pin of the
// certificate the server listens with. At least one user must exist.
func NewNetwork(ui fs.FS, scan scanFunc, pin string) (*Server, error) {
	users, err := store.ListUsers()
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, errors.New("create a dashboard account before serving on the network: deaconguard user add USERNAME; " +
			"in a container, set DEACONGUARD_ADMIN_USER and DEACONGUARD_ADMIN_PASSWORD_FILE to create the first one")
	}
	return newServer(ui, scan, true, pin)
}

func newServer(ui fs.FS, scan scanFunc, network bool, pin string) (*Server, error) {
	lastStop, err := store.LastStop()
	if err != nil {
		return nil, err
	}
	if err := store.InterruptRunningScans(lastStop); err != nil {
		return nil, err
	}
	if err := store.PruneAllScans(store.KeepScansPerHost); err != nil {
		return nil, err
	}
	s := &Server{diagnostics: newDiagnostics(), updates: newUpdateChecker(),
		runner: newRunner(scan), ui: ui, network: network, pin: pin, limiter: newFailureLimiter(), scheduler: &scheduler{},
		notifier:       &notifier{wake: make(chan struct{}, 1)},
		images:         newImageScanner(),
		netScans:       newNetworkScanner(),
		localAvailable: func() error { _, err := local.New(); return err },
	}
	s.agents = newAgentHub(s.runner)
	images := newClusterImages(s)
	s.agents.clusterImages, s.agents.nodeImages = images, images.recordNode
	s.agents.admissionImages = newAdmissionImages(images)
	s.agents.onAdmission = s.admissionReported
	s.runner.onFinish = s.scanFinished
	s.agents.presence.onQuiet = s.agentQuiet
	s.agents.onLive = s.liveReported
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/session", s.session)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("POST /api/login/mfa", s.loginMFA)
	mux.HandleFunc("POST /api/login/passkey/options", s.startPasskeyLogin)
	mux.HandleFunc("POST /api/login/passkey", s.passkeyLogin)
	mux.HandleFunc("GET /api/login/sso", s.startSSO)
	mux.HandleFunc("GET "+ssoCallbackPath, s.ssoCallback)
	mux.HandleFunc("GET /api/account", s.account)
	mux.HandleFunc("PATCH /api/account/appearance", s.saveAppearance)
	mux.HandleFunc("POST /api/account/password", passwordAccount(s.changeOwnPassword))
	mux.HandleFunc("POST /api/account/mfa", passwordAccount(s.startMFA))
	mux.HandleFunc("POST /api/account/mfa/confirm", passwordAccount(s.confirmMFA))
	mux.HandleFunc("POST /api/account/mfa/remove", passwordAccount(s.removeOwnMFA))
	mux.HandleFunc("POST /api/account/recovery-codes", passwordAccount(s.newRecoveryCodes))
	mux.HandleFunc("GET /api/account/passkeys", s.networkOnly(s.listPasskeys))
	mux.HandleFunc("POST /api/account/passkeys/options", s.networkOnly(passwordAccount(s.startPasskey)))
	mux.HandleFunc("POST /api/account/passkeys", s.networkOnly(passwordAccount(s.addPasskey)))
	mux.HandleFunc("PATCH /api/account/passkeys/{id}", s.networkOnly(s.renamePasskey))
	mux.HandleFunc("DELETE /api/account/passkeys/{id}", s.networkOnly(s.removePasskey))
	mux.HandleFunc("DELETE /api/account/sessions/{id}", s.endOwnSession)
	mux.HandleFunc("GET /api/account/tokens", s.networkOnly(s.listOwnAPITokens))
	mux.HandleFunc("POST /api/account/tokens", s.networkOnly(s.createAPIToken))
	mux.HandleFunc("DELETE /api/account/tokens/{id}", s.networkOnly(s.revokeOwnAPIToken))
	mux.HandleFunc("GET /api/diagnostics/cpu", s.needs(store.RoleAdmin, s.cpuProfile))
	mux.HandleFunc("GET /api/tokens", s.needs(store.RoleAdmin, s.networkOnly(s.listAPITokens)))
	mux.HandleFunc("DELETE /api/tokens/{id}", s.needs(store.RoleAdmin, s.networkOnly(s.revokeAPIToken)))
	// Accounts exist only when DeaconGuard serves on the network.
	mux.HandleFunc("GET /api/users", s.needs(store.RoleAdmin, s.networkOnly(s.listUsers)))
	mux.HandleFunc("POST /api/users", s.needs(store.RoleAdmin, s.networkOnly(s.createUser)))
	mux.HandleFunc("PATCH /api/users/{id}", s.needs(store.RoleAdmin, s.networkOnly(s.updateUser)))
	mux.HandleFunc("DELETE /api/users/{id}", s.needs(store.RoleAdmin, s.networkOnly(s.deleteUser)))
	mux.HandleFunc("POST /api/users/{id}/reset-mfa", s.needs(store.RoleAdmin, s.networkOnly(s.resetUserMFA)))
	mux.HandleFunc("POST /api/users/{id}/temporary-password", s.needs(store.RoleAdmin, s.networkOnly(s.setTemporaryPassword)))
	mux.HandleFunc("PATCH /api/settings/security", s.needs(store.RoleAdmin, s.networkOnly(s.updateSecurity)))
	mux.HandleFunc("GET /api/settings/sso", s.needs(store.RoleAdmin, s.networkOnly(s.getSSOSettings)))
	mux.HandleFunc("PUT /api/settings/sso", s.needs(store.RoleAdmin, s.networkOnly(s.saveSSOSettings)))
	mux.HandleFunc("GET /api/audit", s.needs(store.RoleAdmin, s.listAudit))
	mux.HandleFunc("GET /api/enrollment-tokens", s.needs(store.RoleAdmin, s.listEnrollmentTokens))
	mux.HandleFunc("POST /api/enrollment-tokens", s.needs(store.RoleAdmin, s.createEnrollmentToken))
	mux.HandleFunc("DELETE /api/enrollment-tokens/{id}", s.needs(store.RoleAdmin, s.revokeEnrollmentToken))
	mux.HandleFunc("DELETE /api/enrollment-tokens", s.needs(store.RoleAdmin, s.deleteRevokedTokens))
	mux.HandleFunc("GET /api/summary", s.summary)
	mux.HandleFunc("GET /api/hosts", s.listHosts)
	mux.HandleFunc("POST /api/hosts", s.needs(store.RoleAdmin, s.addHost))
	mux.HandleFunc("GET /api/hosts/{id}", s.getHost)
	mux.HandleFunc("GET /api/hosts/{id}/cluster", s.clusterView)
	mux.HandleFunc("GET /api/hosts/{id}/cluster/findings", s.clusterFindings)
	mux.HandleFunc("PATCH /api/hosts/{id}", s.needs(store.RoleOperator, s.updateHost))
	mux.HandleFunc("DELETE /api/hosts/{id}", s.needs(store.RoleAdmin, s.removeHost))
	mux.HandleFunc("PUT /api/hosts/{id}/tags", s.needs(store.RoleOperator, s.setHostTags))
	mux.HandleFunc("PUT /api/hosts/{id}/excluded", s.needs(store.RoleAdmin, s.setExcluded))
	mux.HandleFunc("GET /api/hosts/{id}/live", s.getLive)
	mux.HandleFunc("GET /api/hosts/{id}/admission", s.getAdmission)
	mux.HandleFunc("PUT /api/hosts/{id}/live", s.needs(store.RoleAdmin, s.setLive))
	mux.HandleFunc("POST /api/hosts/{id}/live/test", s.needs(store.RoleOperator, s.testLive))
	mux.HandleFunc("GET /api/update", s.needs(store.RoleAdmin, s.getUpdate))
	mux.HandleFunc("PUT /api/settings/updates", s.needs(store.RoleAdmin, s.setUpdateSettings))
	mux.HandleFunc("GET /api/settings/live", s.liveSettings)
	mux.HandleFunc("PUT /api/settings/live", s.needs(store.RoleAdmin, s.setLiveSettings))
	mux.HandleFunc("POST /api/settings/live/hosts", s.needs(store.RoleAdmin, s.setLiveAll))
	mux.HandleFunc("GET /api/live/allowlist", s.listLiveAllow)
	mux.HandleFunc("POST /api/live/allowlist", s.needs(store.RoleAdmin, s.createLiveAllow))
	mux.HandleFunc("PUT /api/live/allowlist/{id}", s.needs(store.RoleAdmin, s.updateLiveAllow))
	mux.HandleFunc("DELETE /api/live/allowlist/{id}", s.needs(store.RoleAdmin, s.deleteLiveAllow))
	mux.HandleFunc("GET /api/live/alerts/{id}/steps", s.liveAlertSteps)
	mux.HandleFunc("GET /api/live/watched", s.listLiveWatches)
	mux.HandleFunc("POST /api/live/watched", s.needs(store.RoleAdmin, s.createLiveWatch))
	mux.HandleFunc("PUT /api/live/watched/{id}", s.needs(store.RoleAdmin, s.updateLiveWatch))
	mux.HandleFunc("DELETE /api/live/watched/{id}", s.needs(store.RoleAdmin, s.deleteLiveWatch))
	mux.HandleFunc("GET /api/tags", s.listTags)
	mux.HandleFunc("GET /api/settings/sla", s.getSLA)
	mux.HandleFunc("PUT /api/settings/sla", s.needs(store.RoleAdmin, s.updateSLA))
	mux.HandleFunc("GET /api/maintenance", s.listMaintenance)
	mux.HandleFunc("POST /api/maintenance", s.needs(store.RoleOperator, s.addMaintenance))
	mux.HandleFunc("DELETE /api/maintenance/{id}", s.needs(store.RoleOperator, s.deleteMaintenance))
	mux.HandleFunc("GET /api/trends", s.trends)
	mux.HandleFunc("GET /api/checks", s.listChecks)
	mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, buildinfo.Get()) })
	mux.HandleFunc("GET /api/capabilities", s.capabilities)
	mux.HandleFunc("GET /api/server-status", s.serverStatus)
	mux.HandleFunc("GET /api/logs", s.listLogs)
	mux.HandleFunc("GET /api/schedules", s.listSchedules)
	mux.HandleFunc("POST /api/schedules", s.needs(store.RoleOperator, s.createSchedule))
	mux.HandleFunc("PATCH /api/schedules/{id}", s.needs(store.RoleOperator, s.updateSchedule))
	mux.HandleFunc("DELETE /api/schedules/{id}", s.needs(store.RoleOperator, s.deleteSchedule))
	mux.HandleFunc("POST /api/schedules/{id}/run", s.needs(store.RoleOperator, s.runScheduleNow))
	mux.HandleFunc("GET /api/images", s.listImages)
	mux.HandleFunc("POST /api/images", s.needs(store.RoleOperator, s.addImage))
	mux.HandleFunc("GET /api/images/{id}", s.imageDetail)
	mux.HandleFunc("PATCH /api/images/{id}", s.needs(store.RoleOperator, s.updateImage))
	mux.HandleFunc("DELETE /api/images/{id}", s.needs(store.RoleOperator, s.deleteImage))
	mux.HandleFunc("POST /api/images/{id}/scans", s.needs(store.RoleOperator, s.scanImage))
	mux.HandleFunc("GET /api/image-scans/{id}", s.imageScan)
	mux.HandleFunc("GET /api/network-targets", s.listNetworkTargets)
	mux.HandleFunc("POST /api/network-targets", s.needs(store.RoleAdmin, s.createNetworkTarget))
	mux.HandleFunc("GET /api/network-targets/{id}", s.networkTargetDetail)
	mux.HandleFunc("PATCH /api/network-targets/{id}", s.needs(store.RoleAdmin, s.updateNetworkTarget))
	mux.HandleFunc("DELETE /api/network-targets/{id}", s.needs(store.RoleAdmin, s.deleteNetworkTarget))
	mux.HandleFunc("POST /api/network-targets/{id}/scans", s.needs(store.RoleOperator, s.scanNetworkTarget))
	mux.HandleFunc("GET /api/network-scans/{id}", s.networkScan)
	mux.HandleFunc("GET /api/registry-logins", s.needs(store.RoleAdmin, s.listRegistryLogins))
	mux.HandleFunc("POST /api/registry-logins", s.needs(store.RoleAdmin, s.createRegistryLogin))
	mux.HandleFunc("PATCH /api/registry-logins/{id}", s.needs(store.RoleAdmin, s.updateRegistryLogin))
	mux.HandleFunc("POST /api/registry-logins/{id}/check", s.needs(store.RoleAdmin, s.checkRegistryLogin))
	mux.HandleFunc("GET /api/registry-logins/{id}/repositories", s.needs(store.RoleOperator, s.browseRepositories))
	mux.HandleFunc("GET /api/registry-logins/{id}/tags", s.needs(store.RoleOperator, s.browseTags))
	mux.HandleFunc("GET /api/repository-watches", s.listRepositoryWatches)
	mux.HandleFunc("GET /api/repository-watches/{id}", s.repositoryWatch)
	mux.HandleFunc("GET /api/repository-watches/report-channels", s.needs(store.RoleOperator, s.reportChannels))
	mux.HandleFunc("POST /api/repository-watches", s.needs(store.RoleOperator, s.addRepositoryWatch))
	mux.HandleFunc("PATCH /api/repository-watches/{id}", s.needs(store.RoleOperator, s.updateRepositoryWatch))
	mux.HandleFunc("DELETE /api/repository-watches/{id}", s.needs(store.RoleOperator, s.deleteRepositoryWatch))
	mux.HandleFunc("POST /api/repository-watches/{id}/check", s.needs(store.RoleOperator, s.checkRepositoryWatchNow))
	mux.HandleFunc("DELETE /api/registry-logins/{id}", s.needs(store.RoleAdmin, s.deleteRegistryLogin))
	mux.HandleFunc("GET /api/logs/download", s.needs(store.RoleOperator, s.downloadLogs))
	mux.HandleFunc("POST /api/hosts/{id}/scans", s.needs(store.RoleOperator, s.startScan))
	mux.HandleFunc("GET /api/scans/{id}", s.getScan)
	mux.HandleFunc("GET /api/scans/{id}/sbom", s.downloadSBOM)
	mux.HandleFunc("GET /api/scans/{id}/cbom", s.downloadCBOM)
	mux.HandleFunc("DELETE /api/scans/{id}", s.needs(store.RoleOperator, s.deleteScan))
	mux.HandleFunc("GET /api/prompts", s.needs(store.RoleOperator, s.listPrompts))
	mux.HandleFunc("GET /api/activity", s.listActivity)
	mux.HandleFunc("GET /api/scans/{id}/events", s.scanEvents)
	mux.HandleFunc("POST /api/scans/{id}/respond", s.needs(store.RoleOperator, s.respond))
	mux.HandleFunc("GET /api/vulnerabilities", s.listVulnerabilities)
	mux.HandleFunc("GET /api/vulnerabilities/{cve}", s.getVulnerability)
	mux.HandleFunc("POST /api/hosts/{id}/audits", s.needs(store.RoleOperator, s.startAudit))
	mux.HandleFunc("GET /api/audits", s.listAudits)
	mux.HandleFunc("GET /api/audits/{id}", s.getAudit)
	mux.HandleFunc("GET /api/exceptions", s.listExceptions)
	mux.HandleFunc("POST /api/exceptions", s.needs(store.RoleAdmin, s.addException))
	mux.HandleFunc("DELETE /api/exceptions/{id}", s.needs(store.RoleAdmin, s.removeException))
	mux.HandleFunc("GET /api/settings/audit", s.getAuditSettings)
	mux.HandleFunc("PATCH /api/settings/audit", s.needs(store.RoleAdmin, s.updateAuditSettings))
	mux.HandleFunc("POST /api/reports", s.needs(store.RoleOperator, s.createReport))
	mux.HandleFunc("GET /api/reports", s.listReports)
	mux.HandleFunc("GET /api/reports/{id}/download", s.downloadReport)
	mux.HandleFunc("DELETE /api/reports/{id}", s.needs(store.RoleOperator, s.deleteReport))
	mux.HandleFunc("POST /api/reports/verify", s.verifyReport)
	mux.HandleFunc("GET /api/reports/{id}/shares", s.listShares)
	mux.HandleFunc("POST /api/reports/{id}/shares", s.needs(store.RoleOperator, s.createShare))
	mux.HandleFunc("DELETE /api/shares/{id}", s.needs(store.RoleOperator, s.revokeShare))
	mux.HandleFunc("GET /api/settings/reports", s.getBranding)
	mux.HandleFunc("PUT /api/settings/reports", s.needs(store.RoleAdmin, s.updateBranding))
	mux.HandleFunc("GET /api/settings/reports/logo", s.getLogo)
	mux.HandleFunc("PUT /api/settings/reports/logo", s.needs(store.RoleAdmin, s.uploadLogo))
	mux.HandleFunc("DELETE /api/settings/reports/logo", s.needs(store.RoleAdmin, s.removeLogo))
	mux.HandleFunc("GET /api/policies", s.listPolicies)
	mux.HandleFunc("POST /api/policies", s.needs(store.RoleAdmin, s.addPolicy))
	mux.HandleFunc("PATCH /api/policies/{id}", s.needs(store.RoleAdmin, s.updatePolicy))
	mux.HandleFunc("DELETE /api/policies/{id}", s.needs(store.RoleAdmin, s.deletePolicy))
	mux.HandleFunc("GET /api/frameworks", s.listFrameworks)
	mux.HandleFunc("GET /api/notifications", s.needs(store.RoleAdmin, s.listNotifications))
	mux.HandleFunc("POST /api/notifications/channels", s.needs(store.RoleAdmin, s.createChannel))
	mux.HandleFunc("PATCH /api/notifications/channels/{id}", s.needs(store.RoleAdmin, s.updateChannel))
	mux.HandleFunc("DELETE /api/notifications/channels/{id}", s.needs(store.RoleAdmin, s.deleteChannel))
	mux.HandleFunc("POST /api/notifications/channels/{id}/test", s.needs(store.RoleAdmin, s.testChannel))
	mux.HandleFunc("PUT /api/notifications/settings", s.needs(store.RoleAdmin, s.updateNotificationSettings))
	mux.HandleFunc("GET /share/{token}", s.openShare)
	mux.HandleFunc("GET /share/{token}/{file}", s.openShare)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, errors.New("unknown API endpoint"))
	})
	mux.HandleFunc("/", s.serveUI)
	if network {
		agentMux := http.NewServeMux()
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+"enroll", s.agents.enroll(s.limiter))
		agentMux.HandleFunc("GET "+agentapi.PathPrefix+"job", s.agents.authenticated(s.agents.job))
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+"scans/{id}/events", s.agents.authenticated(s.agents.events))
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+"scans/{id}/result", s.agents.authenticated(s.agents.result))
		agentMux.HandleFunc("GET "+agentapi.PathPrefix+agentapi.PathYARARules, s.agents.authenticated(s.agents.yaraRules))
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+agentapi.PathLogs, s.agents.authenticated(s.agents.agentLogs))
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+agentapi.PathLive, s.agents.authenticated(s.agents.agentLive))
		agentMux.HandleFunc("POST "+agentapi.PathPrefix+agentapi.PathAdmission, s.agents.authenticated(s.agents.agentAdmission))
		agentMux.HandleFunc("GET "+agentapi.PathPrefix+agentapi.PathHello, s.agents.authenticated(s.agents.hello))
		agentMux.HandleFunc(agentapi.PathPrefix, func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, errors.New("unknown agent API endpoint"))
		})
		s.agentHandler = s.diagnostics.timed(agentOnly(agentMux))
		browser := s.signedIn(browserChecks(mux, "https"))
		s.handler = s.diagnostics.timed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, agentapi.PathPrefix) {
				agentMux.ServeHTTP(w, r)
				return
			}
			browser.ServeHTTP(w, r)
		}))
		s.agents.start()
	} else {
		s.handler = s.diagnostics.timed(localOnly(browserChecks(mux, "http")))
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// AgentHandler serves the agent API alone, with no dashboard or sign-in, for
// a listener that only agents reach. It is nil in local mode.
func (s *Server) AgentHandler() http.Handler { return s.agentHandler }

// SetAgentPort records the agent listener's port, so the dashboard can point
// new enrollment tokens at it.
func (s *Server) SetAgentPort(port string) {
	s.agentPort = port
	if s.agents != nil {
		s.agents.agentPort = port
	}
}

// agentOnly answers the agent API and nothing else.
func agentOnly(agentMux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !strings.HasPrefix(r.URL.Path, agentapi.PathPrefix) {
			writeError(w, http.StatusNotFound, errors.New("this port only serves DeaconGuard agents; open the dashboard on the server's dashboard port"))
			return
		}
		agentMux.ServeHTTP(w, r)
	})
}

// StartScheduler starts the scheduled scans, digests, notifications and
// image scans; Close stops them.
func (s *Server) StartScheduler() {
	ctx, cancel := context.WithCancel(context.Background())
	s.stopDiagnostics = cancel
	go s.diagnostics.watch(ctx)
	s.startScheduler()
	s.startNotifier()
	s.startImageScanner()
	s.startNetworkScanner()
	s.startUpdateCheck()
}

// Close cancels questions waiting for an answer and blocks until background
// scans finish.
func (s *Server) Close() {
	if s.stopDiagnostics != nil {
		s.stopDiagnostics()
	}
	s.stopScheduler()
	s.stopNotifier()
	s.stopImageScanner()
	s.stopNetworkScanner()
	s.stopUpdateCheck()
	s.agents.stop()
	s.runner.close()
}

// IsLoopback reports whether a listen address only accepts local connections.
func IsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// localOnly rejects requests not addressed to localhost, which blocks DNS
// rebinding in local mode, where there is no sign-in.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsLoopback(hostWithPort(r.Host)) {
			writeError(w, http.StatusForbidden, errors.New("DeaconGuard only answers requests addressed to localhost"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// browserChecks rejects requests that did not come from a page served by this
// server: the Origin, Fetch Metadata, and JSON content-type checks stop other
// websites from changing data.
func browserChecks(next http.Handler, scheme string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "+
				"frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				writeError(w, http.StatusForbidden, errors.New("cross-site requests are not allowed"))
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && origin != scheme+"://"+r.Host {
				writeError(w, http.StatusForbidden, errors.New("cross-origin requests are not allowed"))
				return
			}
			limit := int64(maxRequestBytes)
			mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			switch {
			case r.Method == http.MethodPut && r.URL.Path == logoPath:
				// The report logo is uploaded as the image itself.
				if mediaType != "image/png" && mediaType != "image/jpeg" {
					writeError(w, http.StatusUnsupportedMediaType, errors.New("upload the logo as image/png or image/jpeg"))
					return
				}
				limit = maxLogoRequestBytes
			case r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodPut:
				if mediaType != "application/json" {
					writeError(w, http.StatusUnsupportedMediaType, errors.New("requests must use Content-Type: application/json"))
					return
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

func hostWithPort(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "80")
}

type summary struct {
	Hosts          int                  `json:"hosts"`
	ScannedHosts   int                  `json:"scanned_hosts"`
	AttentionHosts int                  `json:"attention_hosts"`
	Findings       int                  `json:"findings"`
	UniqueCVEs     int                  `json:"unique_cves"`
	Unsupported    int                  `json:"unsupported"`
	StaleFeeds     int                  `json:"stale_feeds"`
	Severity       store.SeverityCounts `json:"severity"`
	// Fixes sums every host's latest package findings by what clears them.
	Fixes store.FixSummary `json:"fixes"`
	// HostsToUpdate counts hosts where updating or restarting fixes
	// something.
	HostsToUpdate int `json:"hosts_to_update"`
	// StaleHosts lists hosts whose latest package results are older than
	// staleAfter, so their findings may be out of date.
	StaleHosts []staleHost `json:"stale_hosts"`
	// ReleaseHosts lists hosts whose release is past its vendor's regular
	// support, as their latest scan found.
	ReleaseHosts     []releaseHost           `json:"release_hosts"`
	HostSummaries    []store.HostSummary     `json:"host_summaries"`
	Checks           map[string]*checkTotals `json:"checks"`
	TopVulnerability []store.Vulnerability   `json:"top_vulnerabilities"`
	// Exploit sums the hosts' latest exploit counts. HostsWithoutData
	// counts scanned hosts whose latest scan had no KEV or EPSS data.
	Exploit exploitTotals `json:"exploit"`
	// SLA counts fixable vulnerabilities past their fix deadline, and due in
	// the next 7 days, host by host; Enabled is false when deadlines are off.
	SLA slaTotals `json:"sla"`
}

type slaTotals struct {
	Enabled      bool `json:"enabled"`
	Overdue      int  `json:"overdue"`
	HostsOverdue int  `json:"hosts_overdue"`
	DueSoon      int  `json:"due_soon"`
}

type exploitTotals struct {
	Known            int `json:"known"`
	KnownFixable     int `json:"known_fixable"`
	Likely           int `json:"likely"`
	HostsWithKnown   int `json:"hosts_with_known"`
	HostsWithoutData int `json:"hosts_without_data"`
}

// staleAfter is how old a host's latest package results may be before the
// dashboard says so.
const staleAfter = 7 * 24 * time.Hour

type staleHost struct {
	ID        string `json:"id"`
	Address   string `json:"address"`
	ScannedAt string `json:"scanned_at"`
	// Scheduled reports whether a schedule covers the host.
	Scheduled bool `json:"scheduled"`
}

type releaseHost struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	OS      string `json:"os"`
	// State is lifecycle.Ended or lifecycle.Extended.
	State string `json:"state"`
	Note  string `json:"note"`
}

// checkTotals aggregates each host's latest result for one check.
type checkTotals struct {
	Hosts             int                  `json:"hosts"`
	HostsWithFindings int                  `json:"hosts_with_findings"`
	Incomplete        int                  `json:"incomplete"`
	NotRun            int                  `json:"not_run"`
	Findings          int                  `json:"findings"`
	Severity          store.SeverityCounts `json:"severity"`
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	result, err := buildSummary()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// buildSummary sums every host's latest results, for the dashboard and the
// notification digest.
func buildSummary() (summary, error) {
	hosts, err := store.HostSummaries()
	if err != nil {
		return summary{}, err
	}
	vulnerabilities, err := store.Vulnerabilities()
	if err != nil {
		return summary{}, err
	}
	result := summary{Hosts: len(hosts), UniqueCVEs: len(vulnerabilities), HostSummaries: hosts, Checks: make(map[string]*checkTotals),
		Fixes: store.FixSummary{Counts: make(map[string]int)}, StaleHosts: make([]staleHost, 0), ReleaseHosts: make([]releaseHost, 0)}
	// A cluster's nodes' vulnerabilities count once, as the cluster's: the
	// same package on three nodes is one thing to fix.
	clusters := map[string]bool{}
	for _, host := range hosts {
		if host.IsCluster() {
			clusters[host.ID] = true
		}
	}
	combined, err := store.ClusterCombinedCounts()
	if err != nil {
		return summary{}, err
	}
	addVulnerabilities := func(findings int, severity store.SeverityCounts, fixes *store.FixSummary, exploit store.ExploitCounts) {
		if exploit.Data {
			result.Exploit.Known += exploit.Known
			result.Exploit.KnownFixable += exploit.KnownFixable
			result.Exploit.Likely += exploit.Likely
			if exploit.Known > 0 {
				result.Exploit.HostsWithKnown++
			}
		} else {
			result.Exploit.HostsWithoutData++
		}
		result.Findings += findings
		result.Severity.Critical += severity.Critical
		result.Severity.High += severity.High
		result.Severity.Medium += severity.Medium
		result.Severity.Low += severity.Low
		result.Severity.Unknown += severity.Unknown
		if fixes != nil {
			for state, count := range fixes.Counts {
				result.Fixes.Counts[state] += count
			}
			result.Fixes.Actionable.Critical += fixes.Actionable.Critical
			result.Fixes.Actionable.High += fixes.Actionable.High
			result.Fixes.Actionable.Medium += fixes.Actionable.Medium
			result.Fixes.Actionable.Low += fixes.Actionable.Low
			result.Fixes.Actionable.Unknown += fixes.Actionable.Unknown
			if fixes.Counts["available"]+fixes.Counts["reboot"] > 0 {
				result.HostsToUpdate++
			}
		}
	}
	exploitData := map[string]bool{}
	for _, host := range hosts {
		if host.ClusterID != "" && host.LastReport != nil && host.LastReport.Exploit.Data {
			exploitData[host.ClusterID] = true
		}
	}
	for id, counts := range combined {
		if !clusters[id] {
			continue
		}
		counts.Exploit.Data = exploitData[id]
		addVulnerabilities(counts.Findings, counts.Severity, &counts.Fixes, counts.Exploit)
	}
	for _, host := range hosts {
		for id, check := range host.Checks {
			totals := result.Checks[id]
			if totals == nil {
				totals = &checkTotals{}
				result.Checks[id] = totals
			}
			// A skipped or failed check examined nothing, so it must not look clean.
			if check.Status == checks.StatusSkipped || check.Status == checks.StatusFailed {
				totals.NotRun++
				continue
			}
			totals.Hosts++
			totals.Findings += check.FindingCount
			if check.FindingCount > 0 {
				totals.HostsWithFindings++
			}
			if check.Status == checks.StatusPartial {
				totals.Incomplete++
			}
			totals.Severity.Critical += check.Severity.Critical
			totals.Severity.High += check.Severity.High
			totals.Severity.Medium += check.Severity.Medium
			totals.Severity.Low += check.Severity.Low
			totals.Severity.Unknown += check.Severity.Unknown
		}
		if host.LastScan != nil && (host.LastScan.Status == store.ScanFailed || store.IsWaiting(host.LastScan.Status)) {
			result.AttentionHosts++
		}
		if host.LastReport == nil {
			continue
		}
		report := host.LastReport
		if started, err := time.Parse(time.RFC3339, report.StartedAt); err == nil && time.Since(started) > staleAfter {
			result.StaleHosts = append(result.StaleHosts, staleHost{ID: host.ID, Address: host.Address, ScannedAt: report.StartedAt, Scheduled: host.NextScan != nil})
		}
		result.ScannedHosts++
		if life := report.Lifecycle; life != nil && (life.State == lifecycle.Ended || life.State == lifecycle.Extended) {
			result.ReleaseHosts = append(result.ReleaseHosts, releaseHost{ID: host.ID, Address: host.Address, OS: report.OS, State: life.State, Note: life.Note})
		}
		result.Unsupported += report.UnsupportedCount
		if report.FeedStale {
			result.StaleFeeds++
		}
		if host.ClusterID != "" && clusters[host.ClusterID] {
			continue // counted with its cluster, above
		}
		addVulnerabilities(report.FindingCount, report.Severity, report.Fixes, report.Exploit)
	}
	// The most severe vulnerabilities an update fixes come first: they are the
	// ones to act on.
	sort.SliceStable(vulnerabilities, func(i, j int) bool {
		return (vulnerabilities[i].FixableHosts > 0) && vulnerabilities[j].FixableHosts == 0
	})
	if len(vulnerabilities) > 10 {
		vulnerabilities = vulnerabilities[:10]
	}
	result.TopVulnerability = vulnerabilities
	if sla, err := store.GetSLA(); err == nil && sla.Enabled {
		result.SLA.Enabled = true
		findings, err := store.LatestFindings()
		if err != nil {
			return summary{}, err
		}
		// Counted once per host and CVE: one CVE often affects several
		// packages of the same source.
		hostsOverdue, counted := map[string]bool{}, map[string]bool{}
		soon := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
		// A cluster's nodes count as the cluster.
		owner := map[string]string{}
		for _, host := range hosts {
			if host.ClusterID != "" && clusters[host.ClusterID] {
				owner[host.ID] = host.ClusterID
			}
		}
		for _, finding := range findings {
			host := finding.HostID
			if cluster := owner[host]; cluster != "" {
				host = cluster
			}
			key := host + " " + finding.CVE
			if counted[key] {
				continue
			}
			switch {
			case finding.Overdue:
				counted[key] = true
				result.SLA.Overdue++
				hostsOverdue[host] = true
			case finding.DueAt != "" && finding.DueAt <= soon && (finding.Fix == "available" || finding.Fix == "reboot"):
				counted[key] = true
				result.SLA.DueSoon++
			}
		}
		result.SLA.HostsOverdue = len(hostsOverdue)
	}
	return result, nil
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := store.HostSummaries()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

type addHostRequest struct {
	// Transport must be "local"; other machines enroll as agents.
	Transport string `json:"transport"`
	AllowSudo bool   `json:"allow_sudo"`
}

type capabilitiesResponse struct {
	// LocalScanning reports whether this server can scan the machine it runs on.
	LocalScanning bool   `json:"local_scanning"`
	LocalReason   string `json:"local_reason,omitempty"`
	Hostname      string `json:"hostname"`
	Username      string `json:"username"`
	// Agents reports whether agents can enroll, which needs network mode.
	Agents bool `json:"agents"`
	// AgentPort is the port of a listener only for agents, if the server has
	// one; new enrollment tokens should point there.
	AgentPort string `json:"agent_port,omitempty"`
	// ClusterAgentURL is the agent address inside a Kubernetes cluster, which
	// the Helm chart sets, for when the dashboard is opened through a
	// port-forward, whose loopback address no agent could use.
	ClusterAgentURL string `json:"cluster_agent_url,omitempty"`
}

func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	response := capabilitiesResponse{LocalScanning: true, Hostname: local.Hostname(), Username: local.Username(), Agents: s.network, AgentPort: s.agentPort,
		ClusterAgentURL: os.Getenv("DEACONGUARD_CLUSTER_AGENT_URL")}
	if err := s.localAvailable(); err != nil {
		response.LocalScanning, response.LocalReason = false, err.Error()
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) addHost(w http.ResponseWriter, r *http.Request) {
	var request addHostRequest
	if !readJSON(w, r, &request) {
		return
	}
	if request.Transport != "" && request.Transport != store.TransportLocal {
		writeError(w, http.StatusBadRequest, errors.New("only this machine can be added here; other machines join by enrolling a DeaconGuard agent"))
		return
	}
	if err := s.localAvailable(); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	host, err := store.AddLocalHost(local.Hostname(), local.Username())
	if errors.Is(err, store.ErrLocalHostExists) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if request.AllowSudo {
		if host, err = store.SetAllowSudo(host.ID, true); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.audit(r, "host.add", host.Address, "this machine")
	writeJSON(w, http.StatusCreated, host)
}

type updateHostRequest struct {
	AllowSudo          *bool `json:"allow_sudo"`
	AutoScanContainers *bool `json:"auto_scan_containers"`
	// Name is the host's display name; "" goes back to its hostname.
	Name *string `json:"name"`
}

func (s *Server) updateHost(w http.ResponseWriter, r *http.Request) {
	var request updateHostRequest
	if !readJSON(w, r, &request) {
		return
	}
	if request.AllowSudo == nil && request.AutoScanContainers == nil && request.Name == nil {
		writeError(w, http.StatusBadRequest, errors.New("nothing to update"))
		return
	}
	var host store.Host
	var err error
	if request.AllowSudo != nil {
		if host, err = store.SetAllowSudo(r.PathValue("id"), *request.AllowSudo); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		s.audit(r, "host.sudo", host.Address, fmt.Sprintf("allow sudo: %t", *request.AllowSudo))
	}
	if request.AutoScanContainers != nil {
		if before, err := store.GetHost(r.PathValue("id")); err == nil {
			if err := store.NodeSettingError(before); err != nil {
				writeError(w, http.StatusConflict, err)
				return
			}
		}
		if host, err = store.SetAutoScanContainers(r.PathValue("id"), *request.AutoScanContainers); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		what := "scan new containers automatically"
		if host.IsCluster() {
			what = "scan the cluster when it changes"
		}
		s.audit(r, "host.containers", host.Address, fmt.Sprintf("%s: %t", what, *request.AutoScanContainers))
	}
	if request.Name != nil {
		before, err := store.GetHost(r.PathValue("id"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if host, err = store.SetHostName(before.ID, *request.Name); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if before.Address != host.Address {
			s.audit(r, "host.rename", host.Address, fmt.Sprintf("was %s; hostname %s", before.Address, host.Hostname))
			serverLog(host.ID, store.LogInfo, "%s renamed %s to %s", s.actor(r), before.Address, host.Address)
		}
	}
	writeJSON(w, http.StatusOK, host)
}

type tagsRequest struct {
	Tags []string `json:"tags"`
}

func (s *Server) setHostTags(w http.ResponseWriter, r *http.Request) {
	var request tagsRequest
	if !readJSON(w, r, &request) {
		return
	}
	host, err := store.GetHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err := store.NodeSettingError(host); err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	tags, err := store.SetHostTags(host.ID, request.Tags)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.audit(r, "host.tags", host.Address, "tags: "+strings.Join(tags, ", "))
	writeJSON(w, http.StatusOK, tagsRequest{Tags: tags})
}

// clusterFindings serves a check's findings on a cluster's nodes, each once
// with the nodes it's on: GET /api/hosts/{id}/cluster/findings?check=packages
// (or malware, antivirus, integrity).
func (s *Server) clusterFindings(w http.ResponseWriter, r *http.Request) {
	host, err := store.GetHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if !host.IsCluster() {
		writeError(w, http.StatusBadRequest, fmt.Errorf("%s isn't a Kubernetes cluster", host.Address))
		return
	}
	check := r.URL.Query().Get("check")
	if check == "" {
		check = checks.Packages
	}
	if check != checks.Packages && check != checks.Malware && check != checks.Antivirus && check != checks.Integrity {
		writeError(w, http.StatusBadRequest, errors.New("check is packages, malware, antivirus or integrity"))
		return
	}
	result, err := store.GetClusterFindings(host.ID, check)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

type excludedRequest struct {
	Excluded *bool `json:"excluded"`
}

// setExcluded leaves a node out of its cluster's scans and live detection,
// or brings it back: PUT /api/hosts/{id}/excluded.
func (s *Server) setExcluded(w http.ResponseWriter, r *http.Request) {
	var request excludedRequest
	if !readJSON(w, r, &request) {
		return
	}
	if request.Excluded == nil {
		writeError(w, http.StatusBadRequest, errors.New("excluded is required"))
		return
	}
	host, err := store.GetHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if host, err = store.SetExcluded(host.ID, *request.Excluded); err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	what := "follows its cluster again"
	if host.Excluded {
		what = "excluded from its cluster's scans and live detection"
	}
	s.audit(r, "host.exclude", host.Address, what)
	serverLog(host.ID, store.LogInfo, "%s: %s %s", s.actor(r), host.Address, what)
	writeJSON(w, http.StatusOK, host)
}

func (s *Server) listTags(w http.ResponseWriter, r *http.Request) {
	tags, err := store.Tags()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, tags)
}

// trends returns daily vulnerability counts: ?days=90 (1 to 365), and
// optionally ?host=ID or ?tag=TAG.
func (s *Server) trends(w http.ResponseWriter, r *http.Request) {
	days := 90
	if text := r.URL.Query().Get("days"); text != "" {
		value, err := strconv.Atoi(text)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("days must be a number"))
			return
		}
		days = value
	}
	points, err := store.Trends(days, store.TrendFilter{HostID: r.URL.Query().Get("host"), Tag: r.URL.Query().Get("tag")}, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, points)
}

func (s *Server) listChecks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, checks.Definitions())
}

type hostDetail struct {
	store.HostSummary
	Scans []store.Scan `json:"scans"`
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hosts, err := store.HostSummaries()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	for _, host := range hosts {
		if host.ID != id {
			continue
		}
		scans, err := store.ListScans(id, store.KeepScansPerHost+len(checks.Definitions()))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, hostDetail{HostSummary: host, Scans: scans})
		return
	}
	writeError(w, http.StatusNotFound, fmt.Errorf("unknown host ID: %s", id))
}

func (s *Server) removeHost(w http.ResponseWriter, r *http.Request) {
	host, err := store.RemoveHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	detail := ""
	if host.Transport == store.TransportAgent {
		detail = "agent credential revoked"
	}
	s.audit(r, "host.remove", host.Address, detail)
	writeJSON(w, http.StatusOK, host)
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	host, err := store.GetHost(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	var request startScanRequest
	if !readJSON(w, r, &request) {
		return
	}
	if len(request.Checks) == 0 {
		request.Checks = []string{checks.Packages}
	}
	selected, err := checks.Normalize(request.Checks)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if host.Transport == store.TransportAgent && !s.network {
		writeError(w, http.StatusConflict, errors.New("agent hosts are scanned when DeaconGuard serves on the network (deaconguard serve --listen 0.0.0.0:8443)"))
		return
	}
	if host.Disconnected != nil {
		writeError(w, http.StatusConflict, fmt.Errorf("%s was disconnected: %s. Enroll its agent again with a new token to scan it", host.Address, host.Disconnected.Reason))
		return
	}
	// A cluster's scan runs the Kubernetes check on the cluster and the
	// other checks asked for on each of its nodes not excluded.
	var nodeChecks []string
	if host.IsCluster() {
		nodeChecks = checks.ForHost(store.KindMachine, selected)
		selected = []string{checks.Kubernetes}
	}
	if err := checkAgentVersion(host, selected); err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	scan, err := s.runner.start(host, selected, false)
	if errors.Is(err, errScanInProgress) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if host.Transport == store.TransportAgent {
		s.agents.wake(host.ID)
	}
	s.audit(r, "scan.start", host.Address, strings.Join(selected, ", "))
	serverLog(host.ID, store.LogInfo, "Scan of %s started by %s: %s", host.Address, s.actor(r), strings.Join(selected, ", "))
	response := startScanResponse{Scan: scan}
	if len(nodeChecks) > 0 {
		response.NodesStarted, response.NodesSkipped = s.scanNodes(r, host, nodeChecks)
	}
	writeJSON(w, http.StatusAccepted, response)
}

type startScanRequest struct {
	Checks []string `json:"checks"`
}

type startScanResponse struct {
	store.Scan
	// For a cluster: how many of its nodes' scans started, and why others
	// didn't.
	NodesStarted int      `json:"nodes_started,omitempty"`
	NodesSkipped []string `json:"nodes_skipped,omitempty"`
}

// scanNodes starts the scans of a cluster's nodes, with the checks each
// node's agent can run.
func (s *Server) scanNodes(r *http.Request, cluster store.Host, selected []string) (started int, skipped []string) {
	nodes, err := store.ClusterNodes(cluster.ID)
	if err != nil {
		return 0, []string{err.Error()}
	}
	for _, node := range nodes {
		reason := ""
		switch {
		case node.Excluded:
			continue
		case node.Disconnected != nil:
			reason = "disconnected"
		default:
			if err := checkAgentVersion(node, selected); err != nil {
				reason = err.Error()
			} else if _, err := s.runner.start(node, selected, false); errors.Is(err, errScanInProgress) {
				reason = "a scan is already queued or running"
			} else if err != nil {
				reason = err.Error()
			}
		}
		if reason != "" {
			skipped = append(skipped, node.Address+": "+reason)
			continue
		}
		started++
		s.agents.wake(node.ID)
		serverLog(node.ID, store.LogInfo, "Scan of %s started by %s with its cluster %s: %s", node.Address, s.actor(r), cluster.Address, strings.Join(selected, ", "))
	}
	if started > 0 {
		s.audit(r, "scan.start", cluster.Address, fmt.Sprintf("%s: %s", plural(started, "node", "nodes"), strings.Join(selected, ", ")))
	}
	return started, skipped
}

func (s *Server) listPrompts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.runner.pending())
}

type respondRequest struct {
	Value  string `json:"value"`
	Cancel bool   `json:"cancel"`
}

// respond answers a scan that is waiting for the sudo password. The answer is
// handed to that scan only.
func (s *Server) respond(w http.ResponseWriter, r *http.Request) {
	var request respondRequest
	if !readJSON(w, r, &request) {
		return
	}
	err := s.runner.respond(r.PathValue("id"), []byte(request.Value), request.Cancel)
	if errors.Is(err, errNoPrompt) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type scanDetail struct {
	Scan   store.Scan     `json:"scan"`
	Report map[string]any `json:"report"`
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	scan, err := store.GetScan(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	detail := scanDetail{Scan: scan}
	if scan.Status == store.ScanSucceeded {
		report, err := store.GetReport(scan.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		detail.Report = report
	}
	writeJSON(w, http.StatusOK, detail)
}

// downloadSBOM writes a scan's software bill of materials: every installed OS
// package and application library, as CycloneDX (the default) or SPDX JSON.
func (s *Server) downloadSBOM(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = sbom.CycloneDX
	}
	report, err := store.GetFullReport(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	contents, name, err := sbom.Build(report, format)
	switch {
	case errors.Is(err, sbom.ErrNoInventory):
		writeError(w, http.StatusNotFound, err)
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err)
		return
	}
	address, _ := report["address"].(string)
	s.audit(r, "scan.sbom", address, strings.ToUpper(format)+" for scan "+r.PathValue("id")[:min(8, len(r.PathValue("id")))])
	header := w.Header()
	if format == sbom.SPDX {
		header.Set("Content-Type", "application/spdx+json")
	} else {
		header.Set("Content-Type", "application/vnd.cyclonedx+json")
	}
	header.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Write(contents)
}

// downloadCBOM writes a scan's cryptography bill of materials: the SSH key
// exchange, host keys and certificates its quantum readiness check found,
// as CycloneDX 1.6.
func (s *Server) downloadCBOM(w http.ResponseWriter, r *http.Request) {
	report, err := store.GetFullReport(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	contents, name, err := sbom.BuildCBOM(report)
	switch {
	case errors.Is(err, sbom.ErrNoCrypto):
		writeError(w, http.StatusNotFound, err)
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	address, _ := report["address"].(string)
	s.audit(r, "scan.cbom", address, "CBOM for scan "+r.PathValue("id")[:min(8, len(r.PathValue("id")))])
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Write(contents)
}

func (s *Server) deleteScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	record, _ := store.GetScan(id)
	err := store.DeleteScan(id)
	switch {
	case errors.Is(err, store.ErrScanInProgress):
		writeError(w, http.StatusConflict, err)
	case err != nil:
		writeError(w, http.StatusNotFound, err)
	default:
		s.runner.forget(id)
		action := "scan.delete"
		if record.Status == store.ScanQueued {
			action = "scan.cancel"
		}
		s.audit(r, action, record.Address, record.StartedAt)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Server) listVulnerabilities(w http.ResponseWriter, r *http.Request) {
	vulnerabilities, err := store.Vulnerabilities()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, vulnerabilities)
}

func (s *Server) getVulnerability(w http.ResponseWriter, r *http.Request) {
	affected, err := store.VulnerabilityHosts(r.PathValue("cve"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, affected)
}

// serveUI serves the built web app, falling back to index.html so client-side
// routes such as /hosts/ID load directly.
func (s *Server) serveUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name != "" {
		if info, err := fs.Stat(s.ui, name); err == nil && !info.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, s.ui, name)
			return
		}
	}
	index, err := fs.ReadFile(s.ui, "index.html")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "The DeaconGuard web UI was not built into this binary. Run `make ui build` and restart.\n")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(index)
}

func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// serverStatus says how the previous run of the server ended, for the
// dashboard to explain an unexpected restart.
func (s *Server) serverStatus(w http.ResponseWriter, r *http.Request) {
	lastStop, err := store.LastStop()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"last_stop": lastStop})
}
