package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/BroJustLeaveMeAlone/DungeonMaster-C2/server/internal/collab"
	"github.com/BroJustLeaveMeAlone/DungeonMaster-C2/server/internal/db"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type playbookTask struct {
	Type  string          `json:"type"`
	Args  json.RawMessage `json:"args"`
	Label string          `json:"label"`
}

type playbookView struct {
	ID         string         `json:"id"`
	CampaignID string         `json:"campaign_id"`
	Name       string         `json:"name"`
	AutoRun    bool           `json:"auto_run"`
	Tasks      []playbookTask `json:"tasks"`
	CreatedAt  time.Time      `json:"created_at"`
}

func (g *gateway) handleListPlaybooks(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Pool.Query(r.Context(),
		`SELECT id, campaign_id, name, auto_run, tasks, created_at
		 FROM playbooks WHERE campaign_id = $1 ORDER BY created_at ASC`,
		r.PathValue("id"))
	if err != nil {
		g.log.Error("list playbooks", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "list failed")
		return
	}
	defer rows.Close()

	var out []playbookView
	for rows.Next() {
		var p playbookView
		var raw []byte
		if err := rows.Scan(&p.ID, &p.CampaignID, &p.Name, &p.AutoRun, &raw, &p.CreatedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan failed")
			return
		}
		if err := json.Unmarshal(raw, &p.Tasks); err != nil {
			p.Tasks = []playbookTask{}
		}
		out = append(out, p)
	}
	if out == nil {
		out = []playbookView{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *gateway) handleCreatePlaybook(w http.ResponseWriter, r *http.Request) {
	campaignID := r.PathValue("id")
	var req struct {
		Name    string         `json:"name"`
		AutoRun *bool          `json:"auto_run"`
		Tasks   []playbookTask `json:"tasks"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return
	}
	autoRun := true
	if req.AutoRun != nil {
		autoRun = *req.AutoRun
	}
	if req.Tasks == nil {
		req.Tasks = []playbookTask{}
	}
	tasksJSON, _ := json.Marshal(req.Tasks)

	var p playbookView
	var raw []byte
	err := db.Pool.QueryRow(r.Context(),
		`INSERT INTO playbooks (campaign_id, name, auto_run, tasks)
		 VALUES ($1, $2, $3, $4::jsonb)
		 RETURNING id, campaign_id, name, auto_run, tasks, created_at`,
		campaignID, req.Name, autoRun, tasksJSON,
	).Scan(&p.ID, &p.CampaignID, &p.Name, &p.AutoRun, &raw, &p.CreatedAt)
	if err != nil {
		g.log.Error("create playbook", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "create failed")
		return
	}
	json.Unmarshal(raw, &p.Tasks) //nolint:errcheck
	writeJSON(w, http.StatusCreated, p)
}

func (g *gateway) handleGetPlaybook(w http.ResponseWriter, r *http.Request) {
	var p playbookView
	var raw []byte
	err := db.Pool.QueryRow(r.Context(),
		`SELECT id, campaign_id, name, auto_run, tasks, created_at FROM playbooks WHERE id = $1`,
		r.PathValue("id"),
	).Scan(&p.ID, &p.CampaignID, &p.Name, &p.AutoRun, &raw, &p.CreatedAt)
	if err != nil {
		writeError(w, http.StatusNotFound, "playbook not found")
		return
	}
	json.Unmarshal(raw, &p.Tasks) //nolint:errcheck
	writeJSON(w, http.StatusOK, p)
}

func (g *gateway) handleUpdatePlaybook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string         `json:"name"`
		AutoRun bool           `json:"auto_run"`
		Tasks   []playbookTask `json:"tasks"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.Tasks == nil {
		req.Tasks = []playbookTask{}
	}
	tasksJSON, _ := json.Marshal(req.Tasks)

	tag, err := db.Pool.Exec(r.Context(),
		`UPDATE playbooks SET name = $2, auto_run = $3, tasks = $4::jsonb WHERE id = $1`,
		r.PathValue("id"), req.Name, req.AutoRun, tasksJSON)
	if err != nil || tag.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "playbook not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *gateway) handleDeletePlaybook(w http.ResponseWriter, r *http.Request) {
	tag, err := db.Pool.Exec(r.Context(),
		`DELETE FROM playbooks WHERE id = $1`, r.PathValue("id"))
	if err != nil || tag.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "playbook not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// runPlaybooks auto-queues tasks from all auto_run playbooks for a campaign on first check-in.
// Must be called in a goroutine — runs after register response is sent.
func (s *C2Server) runPlaybooks(campaignID, sessionID string) {
	if campaignID == "" {
		return
	}
	ctx := context.Background()

	rows, err := db.Pool.Query(ctx,
		`SELECT tasks FROM playbooks WHERE campaign_id = $1 AND auto_run = TRUE ORDER BY created_at ASC`,
		campaignID)
	if err != nil {
		s.log.Warn("playbook: query", zap.Error(err), zap.String("campaign_id", campaignID))
		return
	}
	defer rows.Close()

	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var tasks []playbookTask
		if err := json.Unmarshal(raw, &tasks); err != nil || len(tasks) == 0 {
			continue
		}
		for _, t := range tasks {
			args := []byte(t.Args)
			if len(args) == 0 {
				args = []byte("{}")
			}
			taskID := uuid.New().String()
			if _, err := db.Pool.Exec(ctx,
				`INSERT INTO tasks (id, session_id, type, args, status) VALUES ($1, $2, $3, $4, 'queued')`,
				taskID, sessionID, t.Type, args,
			); err != nil {
				s.log.Warn("playbook: insert task", zap.Error(err), zap.String("type", t.Type))
				continue
			}
			go s.bus.Publish(ctx, collab.Event{
				Type:       collab.EventTaskQueued,
				CampaignID: campaignID,
				SessionID:  sessionID,
			})
		}
	}
}
