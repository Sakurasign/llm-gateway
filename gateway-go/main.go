package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	DatabaseURL   string
	AdminUsername string
	AdminPassword string
	ListenAddr    string
	ConsoleDir    string
	DataKey       []byte
}

// buildPostgresDSN constructs a properly percent-encoded PostgreSQL DSN from discrete connection fields
// so passwords containing '/', '#', '?', '%', '@' or spaces never break pgx URL parsing (P2-05).
func buildPostgresDSN(host, port, user, password, database, sslmode string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if port == "" {
		port = "5432"
	}
	user = strings.TrimSpace(user)
	database = strings.TrimSpace(database)
	sslmode = strings.TrimSpace(sslmode)
	if sslmode == "" {
		sslmode = "disable"
	}
	u := &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, password),
		Host:     net.JoinHostPort(host, port),
		Path:     "/" + database,
		RawQuery: url.Values{"sslmode": []string{sslmode}}.Encode(),
	}
	return u.String()
}

func resolveDatabaseURLFromEnv() string {
	if raw := strings.TrimSpace(os.Getenv("SAKURA_DATABASE_URL")); raw != "" {
		return raw
	}
	host := strings.TrimSpace(os.Getenv("SAKURA_PG_HOST"))
	if host == "" {
		return ""
	}
	return buildPostgresDSN(
		host,
		os.Getenv("SAKURA_PG_PORT"),
		os.Getenv("SAKURA_PG_USER"),
		os.Getenv("SAKURA_PG_PASSWORD"),
		os.Getenv("SAKURA_PG_DATABASE"),
		os.Getenv("SAKURA_PG_SSLMODE"),
	)
}

func loadConfig() (Config, error) {
	cfg := Config{
		DatabaseURL:   resolveDatabaseURLFromEnv(),
		AdminUsername: strings.TrimSpace(os.Getenv("SAKURA_ADMIN_USERNAME")),
		AdminPassword: os.Getenv("SAKURA_ADMIN_PASSWORD"),
		ListenAddr:    strings.TrimSpace(os.Getenv("SAKURA_LISTEN")),
		ConsoleDir:    strings.TrimSpace(os.Getenv("SAKURA_CONSOLE_DIR")),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("SAKURA_DATABASE_URL or SAKURA_PG_HOST is required")
	}
	if cfg.AdminUsername == "" {
		cfg.AdminUsername = "admin"
	}
	if cfg.AdminPassword == "" {
		return Config{}, errors.New("SAKURA_ADMIN_PASSWORD is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:18082"
	}
	rawKey := strings.TrimSpace(os.Getenv("SAKURA_DATA_KEY"))
	key, err := hex.DecodeString(rawKey)
	if err != nil || len(key) != 32 {
		return Config{}, errors.New("SAKURA_DATA_KEY must be a 64-char hex string (32 bytes)")
	}
	cfg.DataKey = key
	return cfg, nil
}

func main() {
	importLegacy := flag.Bool("import-legacy", false, "validate legacy users, balances and direct channels with a read-only MySQL snapshot")
	apply := flag.Bool("apply", false, "commit an import to an empty PostgreSQL schema")
	flag.Parse()
	if *apply && !*importLegacy {
		log.Fatal("--apply requires --import-legacy")
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("pgxpool init failed: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("postgres ping failed: %v", err)
	}

	store, err := NewStore(pool, cfg.DataKey)
	if err != nil {
		log.Fatalf("store init failed: %v", err)
	}
	if *importLegacy {
		source := os.Getenv("SAKURA_LEGACY_MYSQL_DSN")
		if source == "" {
			log.Fatal("SAKURA_LEGACY_MYSQL_DSN is required")
		}
		report, err := store.importLegacy(ctx, source, cfg, os.Getenv("SAKURA_LEGACY_CONFIG_KEY"), os.Getenv("SAKURA_LEGACY_JWT_SECRET"), *apply)
		if err != nil {
			log.Fatalf("legacy import failed: %v", err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatalf("write import report failed: %v", err)
		}
		return
	}
	if err := store.MigrateAndSeed(ctx, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		log.Fatalf("migration failed: %v", err)
	}

	srv := NewServer(store, nil)
	defer srv.CloseProxyRuntime()
	srv.reviewJournal, err = makeReviewJournal(store)
	if err != nil {
		log.Fatalf("create billing recovery directory: %T", err)
	}
	go srv.recoverPendingBilling(ctx)
	go store.flagStaleReservations(ctx)
	if cfg.ConsoleDir != "" {
		if _, err := os.Stat(filepath.Join(cfg.ConsoleDir, "index.html")); err != nil {
			log.Fatal("console directory must contain a built index.html")
		}
		srv.console = http.FileServer(http.Dir(cfg.ConsoleDir))
	}
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("sakura gateway-go listening on %s", cfg.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("listen: %w", err)
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	}
}
