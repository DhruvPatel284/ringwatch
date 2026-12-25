//go:build !linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"

	"github.com/DhruvPatel284/ringwatch/internal/config"
)

func run(_ context.Context, _ config.Config, _ *slog.Logger) error {
	return fmt.Errorf("ringwatch runtime execution requires Linux (kernel 5.8+ with BTF), unsupported OS: %s/%s", runtime.GOOS, runtime.GOARCH)
}
