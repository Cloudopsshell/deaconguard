package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"deaconguard/internal/live"
	"deaconguard/internal/store"
)

type liveStepsResponse struct {
	// Host is the machine the commands are for; for a pod, its node.
	Host  string      `json:"host"`
	Steps []live.Step `json:"steps"`
}

// liveAlertSteps says how to check, stop and follow up an alert, for an
// admin to do: GET /api/live/alerts/{id}/steps. It only answers with text;
// neither the server nor the agent runs any of it.
func (s *Server) liveAlertSteps(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the alert's ID must be a number"))
		return
	}
	alert, err := store.LiveAlertByID(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, errors.New("no such alert; alerts are kept for 30 days"))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	steps := live.Steps(alert.Alert)
	if steps == nil {
		steps = []live.Step{}
	}
	writeJSON(w, http.StatusOK, liveStepsResponse{Host: alert.Host, Steps: steps})
}
