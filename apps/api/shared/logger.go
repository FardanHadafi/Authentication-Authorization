package shared

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

const (
	defaultMaxLogSizeBytes = 50 * 1024 * 1024 // 50 MiB per log file
	defaultMaxLogBackups   = 5
)

// rotatingFileWriter is a lightweight, thread-safe size-rotating file writer
// that prevents unbounded disk growth when file logging is explicitly enabled via LOG_DIR.
type rotatingFileWriter struct {
	mu         sync.Mutex
	path       string
	maxSize    int64
	maxBackups int
	file       *os.File
	size       int64
}

func newRotatingFileWriter(path string, maxSize int64, maxBackups int) (*rotatingFileWriter, error) {
	w := &rotatingFileWriter{
		path:       path,
		maxSize:    maxSize,
		maxBackups: maxBackups,
	}
	if err := w.openExistingOrNew(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingFileWriter) openExistingOrNew() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *rotatingFileWriter) rotate() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}

	for i := w.maxBackups - 1; i >= 1; i-- {
		oldName := fmt.Sprintf("%s.%d", w.path, i)
		newName := fmt.Sprintf("%s.%d", w.path, i+1)
		_ = os.Rename(oldName, newName)
	}
	_ = os.Rename(w.path, fmt.Sprintf("%s.1", w.path))

	return w.openExistingOrNew()
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		if err := w.openExistingOrNew(); err != nil {
			return 0, err
		}
	}

	if w.maxSize > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// InitLoggerWithConfig initializes structured JSON logging.
// Following 12-factor container best practices, it logs solely to stdout unless logDir is explicitly configured.
// When logDir is set, a size-bounded rotating file writer is attached and its cleanup function is returned.
func InitLoggerWithConfig(logDir string, isProd bool) (*slog.Logger, func() error) {
	options := slog.HandlerOptions{
		Level:     slog.LevelInfo,
		AddSource: !isProd,
	}

	var writer io.Writer = os.Stdout
	cleanup := func() error { return nil }

	if logDir != "" {
		if err := os.MkdirAll(logDir, 0750); err == nil {
			logFilePath := filepath.Join(logDir, "app.log")
			if rf, err := newRotatingFileWriter(logFilePath, defaultMaxLogSizeBytes, defaultMaxLogBackups); err == nil {
				writer = io.MultiWriter(os.Stdout, rf)
				cleanup = rf.Close
			}
		}
	}

	handler := slog.NewJSONHandler(writer, &options)
	logger := slog.New(handler)
	slog.SetDefault(logger)

	return logger, cleanup
}

// InitLogger initializes a stdout-only structured JSON logger.
func InitLogger() *slog.Logger {
	logger, _ := InitLoggerWithConfig("", false)
	return logger
}
