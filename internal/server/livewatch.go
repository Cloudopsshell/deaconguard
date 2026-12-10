package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"deaconguard/internal/live"
	"deaconguard/internal/store"
)

type liveWatchRequest struct {
	Path     string `json:"path"`
	Severity string `json:"severity"`
	HostID   string `json:"host_id"`
	Note     string `json:"note"`
}

func (request liveWatchRequest) watch() store.LiveWatch {
	trim := strings.TrimSpace
	return store.LiveWatch{Watch: live.Watch{Path: trim(request.Path), Severity: trim(request.Severity)},
		HostID: trim(request.HostID), Note: trim(request.Note)}
}

// describeLiveWatch says what a watched path covers, for the audit log.
func describeLiveWatch(watch store.LiveWatch) string {
	scope := "all hosts"
	if watch.HostID != "" {
		scope = watch.HostID
		if host, err := store.GetHost(watch.HostID); err == nil {
			scope = host.Address
		}
	}
	return watch.Path + " (" + strings.ToLower(watch.Severity) + "); on " + scope
}

// listLiveWatches serves the watched paths: GET /api/live/watched.
func (s *Server) listLiveWatches(w http.ResponseWriter, r *http.Request) {
	watches, err := store.ListLiveWatches()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, watches)
}

// createLiveWatch adds a watched path: POST /api/live/watched.
func (s *Server) createLiveWatch(w http.ResponseWriter, r *http.Request) {
	var request liveWatchRequest
	if !readJSON(w, r, &request) {
		return
	}
	watch := request.watch()
	id, err := store.CreateLiveWatch(watch, s.actor(r), time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	saved, err := store.GetLiveWatch(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.audit(r, "live.watch_add", strconv.FormatInt(id, 10), describeLiveWatch(saved))
	serverLog(saved.HostID, store.LogInfo, "%s added a watched path for live detection: %s", s.actor(r), describeLiveWatch(saved))
	writeJSON(w, http.StatusCreated, saved)
}

func liveWatchID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, store.ErrLiveWatchNotFound)
		return 0, false
	}
	return id, true
}

// updateLiveWatch changes a watched path: PUT /api/live/watched/{id}.
func (s *Server) updateLiveWatch(w http.ResponseWriter, r *http.Request) {
	id, ok := liveWatchID(w, r)
	if !ok {
		return
	}
	var request liveWatchRequest
	if !readJSON(w, r, &request) {
		return
	}
	before, err := store.GetLiveWatch(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	watch := request.watch()
	watch.ID = id
	if err := store.UpdateLiveWatch(watch, time.Now()); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrLiveWatchNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	saved, err := store.GetLiveWatch(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.audit(r, "live.watch_change", strconv.FormatInt(id, 10), describeLiveWatch(before)+" → "+describeLiveWatch(saved))
	writeJSON(w, http.StatusOK, saved)
}

// deleteLiveWatch removes a watched path: DELETE /api/live/watched/{id}.
func (s *Server) deleteLiveWatch(w http.ResponseWriter, r *http.Request) {
	id, ok := liveWatchID(w, r)
	if !ok {
		return
	}
	before, err := store.GetLiveWatch(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err := store.DeleteLiveWatch(id); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	s.audit(r, "live.watch_remove", strconv.FormatInt(id, 10), describeLiveWatch(before))
	serverLog(before.HostID, store.LogInfo, "%s removed a watched path from live detection: %s", s.actor(r), describeLiveWatch(before))
	w.WriteHeader(http.StatusNoContent)
}
