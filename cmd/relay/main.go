package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackma15115/relay-legado/internal/api"
	"github.com/jackma15115/relay-legado/internal/config"
)

func main() {
	cfg := config.Load(nil)
	srv := api.NewServer(cfg)

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.ExecTimeout + 15*time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("[booksource-relay %s] listening on %s (data=%s, adminProtected=%v)",
			api.Version, cfg.Addr, cfg.DataDir, cfg.AdminToken != "")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[booksource-relay] listen error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[booksource-relay] shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[booksource-relay] graceful shutdown error: %v", err)
	}
}
