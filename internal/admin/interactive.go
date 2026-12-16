package admin

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
	"github.com/jackma15115/relay-legado/internal/runner"
	"github.com/jackma15115/relay-legado/internal/store"
)

const (
	interactionTTL        = 5 * time.Minute
	maxActiveInteractions = 32
)

type browserReply struct {
	resp *legado.StrResponse
	err  error
}

type actionDone struct {
	res *legado.ExecutionResult[any]
	err error
}

type interactionJob struct {
	id        string
	managed   store.ManagedSource
	cancel    context.CancelFunc
	promptCh  chan legado.BrowserRequest
	replyCh   chan browserReply
	doneCh    chan actionDone
	createdAt time.Time

	mu      sync.Mutex
	pending *legado.BrowserRequest
}

func (j *interactionJob) setPending(req *legado.BrowserRequest) {
	j.mu.Lock()
	j.pending = req
	j.mu.Unlock()
}

func (j *interactionJob) getPending() *legado.BrowserRequest {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.pending == nil {
		return nil
	}
	cp := *j.pending
	return &cp
}

type interactionStore struct {
	mu   sync.Mutex
	jobs map[string]*interactionJob
}

func newInteractionStore() *interactionStore {
	return &interactionStore{jobs: make(map[string]*interactionJob)}
}

func (s *interactionStore) put(job *interactionJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, old := range s.jobs {
		if now.Sub(old.createdAt) > interactionTTL+time.Minute {
			old.cancel()
			delete(s.jobs, id)
		}
	}
	for len(s.jobs) >= maxActiveInteractions {
		var oldestID string
		var oldestTime time.Time
		for id, cur := range s.jobs {
			if oldestID == "" || cur.createdAt.Before(oldestTime) {
				oldestID = id
				oldestTime = cur.createdAt
			}
		}
		if oldestID == "" {
			break
		}
		s.jobs[oldestID].cancel()
		delete(s.jobs, oldestID)
	}
	s.jobs[job.id] = job
}

func (s *interactionStore) get(id string) (*interactionJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	return j, ok
}

func (s *interactionStore) delete(id string) {
	s.mu.Lock()
	delete(s.jobs, id)
	s.mu.Unlock()
}

func (h *Handler) startInteractiveLoginAction(w http.ResponseWriter, r *http.Request, managed store.ManagedSource, payload legado.LoginActionPayload) {
	ctx, cancel := context.WithTimeout(context.Background(), interactionTTL)
	job := &interactionJob{
		id:        "ix_" + config.GenerateRandomToken(12),
		managed:   managed,
		cancel:    cancel,
		promptCh:  make(chan legado.BrowserRequest),
		replyCh:   make(chan browserReply),
		doneCh:    make(chan actionDone, 1),
		createdAt: time.Now(),
	}
	h.interactions.put(job)

	go func() {
		defer func() {
			cancel()
			h.interactions.delete(job.id)
		}()
		res, err := runner.RunTaskWithOptions(ctx, h.runner, managed, runner.TaskOptions{
			ContextTimeout: interactionTTL,
			BrowserHandler: func(bctx context.Context, req legado.BrowserRequest) (*legado.StrResponse, error) {
				job.setPending(&req)
				select {
				case job.promptCh <- req:
				case <-bctx.Done():
					job.setPending(nil)
					return nil, bctx.Err()
				}
				select {
				case rep := <-job.replyCh:
					job.setPending(nil)
					return rep.resp, rep.err
				case <-bctx.Done():
					job.setPending(nil)
					return nil, bctx.Err()
				}
			},
		}, func(session *legado.JSSession) (*legado.ExecutionResult[any], error) {
			return legado.ExecSourceLoginAction(session, payload)
		})
		job.doneCh <- actionDone{res: res, err: err}
	}()

	h.waitInteractionStep(r.Context(), w, job)
}

func (h *Handler) waitInteractionStep(reqCtx context.Context, w http.ResponseWriter, job *interactionJob) {
	select {
	case prompt := <-job.promptCh:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"status":        "browser_prompt",
			"interactionId": job.id,
			"prompt":        prompt,
		})
	case done := <-job.doneCh:
		h.writeActionDone(w, job.managed, done)
	case <-reqCtx.Done():
		job.cancel()
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{
			"ok":    false,
			"error": "执行超时或请求已中断",
		})
	}
}

func (h *Handler) writeActionDone(w http.ResponseWriter, managed store.ManagedSource, done actionDone) {
	if done.err != nil {
		h.stats.Log("error", "书源交互脚本失败 ("+managed.Source.BookSourceName+"): "+done.err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":     false,
			"status": "error",
			"error":  done.err.Error(),
		})
		return
	}
	h.store.InvalidateSourceCaches(managed.ID)
	h.stats.Log("auth", "执行书源交互动作: "+managed.Source.BookSourceName)
	var data any
	var logs []legado.DebugLogEntry
	var toasts []string
	if done.res != nil {
		data = done.res.Data
		logs = done.res.Logs
		toasts = done.res.Toasts
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": "done",
		"data":   data,
		"logs":   logs,
		"toasts": toasts,
		"state":  h.store.SummarizeSourceState(managed.ID, managed.Source.BookSourceURL),
	})
}

func (h *Handler) apiInteraction(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.SplitN(rest, "/", 2)
	id := strings.TrimSpace(parts[0])
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少 interactionId"})
		return
	}
	job, ok := h.interactions.get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "交互会话已结束或已过期，请重新触发操作"})
		return
	}

	if r.Method == http.MethodDelete || action == "cancel" {
		job.cancel()
		h.interactions.delete(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "cancelled"})
		return
	}

	if action != "submit" || r.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未知交互接口"})
		return
	}

	var body struct {
		HTML         string `json:"html"`
		Cancelled    bool   `json:"cancelled"`
		CookieDomain string `json:"cookieDomain"`
		CookieValue  string `json:"cookieValue"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	pending := job.getPending()
	targetURL := ""
	if pending != nil {
		targetURL = pending.URL
	}
	resp := &legado.StrResponse{
		URL:        targetURL,
		Code:       200,
		Headers:    map[string]string{},
		RawHeaders: map[string][]string{},
	}
	if !body.Cancelled {
		resp.Body = body.HTML
	}
	if dom := strings.TrimSpace(body.CookieDomain); dom != "" && strings.TrimSpace(body.CookieValue) != "" {
		resp.Cookies = map[string]string{dom: strings.TrimSpace(body.CookieValue)}
	}

	select {
	case job.replyCh <- browserReply{resp: resp}:
	case done := <-job.doneCh:
		h.writeActionDone(w, job.managed, done)
		return
	case <-r.Context().Done():
		job.cancel()
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{"ok": false, "error": "提交交互结果超时"})
		return
	}

	h.waitInteractionStep(r.Context(), w, job)
}
