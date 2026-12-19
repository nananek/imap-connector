package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/nananek/imap-connector/internal/app"
	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/config"
	"github.com/nananek/imap-connector/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "hash-password":
			return runHashPassword()
		case "set-password":
			return runSetPassword()
		case "-h", "--help", "help":
			printUsage()
			return nil
		default:
			printUsage()
			return fmt.Errorf("unknown command: %s", os.Args[1])
		}
	}
	return runServer()
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `imap-connector

Usage:
  imap-connector                 Start the HTTP server (MCP + admin UI)
  imap-connector hash-password   Read a password from stdin and print its Argon2id hash
  imap-connector set-password    Read a password from stdin and update/reset the admin password in the DB`)
}

func runHashPassword() error {
	password, err := readPassword("New admin password: ")
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func runSetPassword() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	password, err := readPassword("New admin password: ")
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()
	adminUser, err := st.GetAdmin()
	if err != nil {
		return err
	}
	if adminUser == nil {
		if err := st.CreateAdmin(cfg.AdminUser, hash, now); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Initialized admin user with the new password.")
		return nil
	}
	if err := st.UpdateAdminPasswordAndDeleteSessions(hash, now); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Updated admin password and cleared all sessions.")
	return nil
}

func readPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	var password string
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		password = string(b)
	} else {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 8192))
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		password = strings.TrimRight(string(b), "\r\n")
	}
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	return password, nil
}

func runServer() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	adminUser, err := st.GetAdmin()
	if err != nil {
		return err
	}
	if adminUser == nil {
		if cfg.AdminPasswordHash == "" {
			return errors.New("APP_ADMIN_PASSWORD_HASH is required for the initial admin user; generate one with `imap-connector hash-password`")
		}
		if err := auth.ValidatePasswordHash(cfg.AdminPasswordHash); err != nil {
			return fmt.Errorf("APP_ADMIN_PASSWORD_HASH is invalid: %w", err)
		}
		if err := st.CreateAdmin(cfg.AdminUser, cfg.AdminPasswordHash, time.Now().UTC()); err != nil {
			return err
		}
		logger.Info("initialized admin user", "username", cfg.AdminUser)
	}

	application, err := app.New(cfg, st, logger)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           application.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server listening",
			"addr", cfg.ListenAddr,
			"public_url_set", cfg.PublicURL != "",
		)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	}
}
