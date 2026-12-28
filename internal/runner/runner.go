package runner

import (
	"context"
	"sync"
	"time"

	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
	"github.com/jackma15115/relay-legado/internal/netx"
	"github.com/jackma15115/relay-legado/internal/store"
)

const maxConcurrentPerSource = 4

type sourceSlot struct {
	sem      chan struct{}
	rateMu   sync.Mutex
	nextSlot time.Time
}

// Runner 负责按书源有界并发调度、每源出站限流、SSRF 策略注入与状态增量持久化。
type Runner struct {
	cfg   *config.Config
	store *store.Store
	stats *store.Stats

	mu    sync.Mutex
	slots map[string]*sourceSlot
}

func New(cfg *config.Config, st *store.Store, stats *store.Stats) *Runner {
	return &Runner{
		cfg:   cfg,
		store: st,
		stats: stats,
		slots: make(map[string]*sourceSlot),
	}
}

func (r *Runner) SSRFPolicy() netx.SSRFPolicy {
	return netx.SSRFPolicy{
		AllowPrivateNets:    r.cfg.AllowPrivateNets,
		AllowedPrivateHosts: r.cfg.AllowedPrivateHosts,
		MaxResponseBytes:    r.cfg.MaxUpstreamBytes,
		DefaultTimeout:      r.cfg.HTTPTimeout,
	}
}

func (r *Runner) slotFor(sourceID string) *sourceSlot {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.slots[sourceID]
	if !ok {
		s = &sourceSlot{
			sem: make(chan struct{}, maxConcurrentPerSource),
		}
		r.slots[sourceID] = s
	}
	return s
}

func waitWithCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type TaskOptions struct {
	ContextTimeout time.Duration
	BrowserHandler legado.BrowserPromptFunc
}

func RunTask[T any](
	ctx context.Context,
	r *Runner,
	managed store.ManagedSource,
	fn func(session *legado.JSSession) (*legado.ExecutionResult[T], error),
) (*legado.ExecutionResult[T], error) {
	return RunTaskWithOptions(ctx, r, managed, TaskOptions{}, fn)
}

func RunTaskWithOptions[T any](
	ctx context.Context,
	r *Runner,
	managed store.ManagedSource,
	opts TaskOptions,
	fn func(session *legado.JSSession) (*legado.ExecutionResult[T], error),
) (*legado.ExecutionResult[T], error) {
	authOwnerID := r.store.ResolveAuthSourceID(managed.ID)
	slot := r.slotFor(authOwnerID)
	select {
	case slot.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-slot.sem }()

	set := r.cfg.Snapshot()
	intervalMS := set.DefaultIntervalMS
	if managed.MinIntervalMS != nil {
		intervalMS = *managed.MinIntervalMS
	}
	interval := time.Duration(intervalMS) * time.Millisecond

	deviceID := set.DeviceID
	if managed.DeviceID != nil && *managed.DeviceID != "" {
		deviceID = *managed.DeviceID
	} else if authOwnerID != managed.ID {
		if owner, ok := r.store.GetSource(authOwnerID); ok && owner.DeviceID != nil && *owner.DeviceID != "" {
			deviceID = *owner.DeviceID
		}
	}

	snap := r.store.GetSourceState(managed.ID)
	jar := legado.NewMemoryCookieJar(snap.Cookies)
	kv := legado.NewMemoryKVStore(snap.KV)
	policy := r.SSRFPolicy()

	fetcher := func(fctx context.Context, req netx.Request) (*netx.Response, error) {
		if interval > 0 {
			slot.rateMu.Lock()
			now := time.Now()
			scheduled := slot.nextSlot
			if now.After(scheduled) {
				scheduled = now
			}
			slot.nextSlot = scheduled.Add(interval)
			wait := scheduled.Sub(now)
			slot.rateMu.Unlock()
			if wait > 0 {
				if err := waitWithCtx(fctx, wait); err != nil {
					return nil, err
				}
			}
		}
		return netx.Fetch(fctx, req, policy)
	}

	ctxTimeout := opts.ContextTimeout
	if ctxTimeout <= 0 {
		ctxTimeout = r.cfg.ExecTimeout
	}
	taskCtx, cancel := context.WithTimeout(ctx, ctxTimeout)
	defer cancel()

	session := legado.NewJSSession(taskCtx, r.cfg.ExecTimeout, managed.Source, jar, kv, deviceID, fetcher)
	defer session.Close()
	session.BrowserHandler = opts.BrowserHandler
	res, err := fn(session)
	r.stats.RecordExec(err)
	if err != nil {
		_ = r.store.ApplyMutations(managed.ID, kv.BuildMutations(jar))
		return nil, err
	}
	if res != nil {
		if saveErr := r.store.ApplyMutations(managed.ID, res.Mutations); saveErr != nil {
			r.stats.Log("error", "保存书源状态失败 ("+managed.Source.BookSourceName+"): "+saveErr.Error())
		}
		if res.RefreshExplore {
			r.store.InvalidateSourceCaches(managed.ID)
		}
	}
	return res, nil
}
