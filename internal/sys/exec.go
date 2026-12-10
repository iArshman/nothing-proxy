package sys

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"nothing-proxy/internal/domain"
)

// CappedLogWriter appends log bytes to a file, truncating the oldest half when exceeding MaxLogBytes.
type CappedLogWriter struct {
	mu      sync.Mutex
	path    string
	onWrite func([]byte)
}

// NewCappedLogWriter creates a CappedLogWriter targeting path.
func NewCappedLogWriter(path string) *CappedLogWriter {
	return &CappedLogWriter{path: path}
}

// SetPath updates the destination log file path safely.
func (w *CappedLogWriter) SetPath(path string) {
	w.mu.Lock()
	w.path = path
	w.mu.Unlock()
}

// SetOnWrite registers an optional callback invoked with a copy of each written log chunk.
func (w *CappedLogWriter) SetOnWrite(fn func([]byte)) {
	w.mu.Lock()
	w.onWrite = fn
	w.mu.Unlock()
}

// Path returns the configured log file path.
func (w *CappedLogWriter) Path() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.path
}

// Write appends p to the log file while capping its total size at domain.MaxLogBytes.
func (w *CappedLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if info, err := os.Stat(w.path); err == nil && info.Size() > domain.MaxLogBytes {
		if data, readErr := os.ReadFile(w.path); readErr == nil && len(data) > domain.MaxLogBytes/2 {
			_ = os.WriteFile(w.path, data[len(data)-domain.MaxLogBytes/2:], 0644)
		}
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		w.mu.Unlock()
		return 0, err
	}
	n, writeErr := f.Write(p)
	_ = f.Close()
	cb := w.onWrite
	w.mu.Unlock()

	if cb != nil && n > 0 {
		cp := make([]byte, n)
		copy(cp, p[:n])
		cb(cp)
	}
	return n, writeErr
}

// RunCmd executes an external binary and returns an error annotated with trimmed combined output on failure.
func RunCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunCmdIgnoreErr executes an external binary and discards its result and output.
func RunCmdIgnoreErr(name string, args ...string) {
	_ = exec.Command(name, args...).Run()
}

// WriteSysctl writes val to a sysctl path only when the current value differs.
func WriteSysctl(path, val string) {
	if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(data)) == strings.TrimSpace(val) {
		return
	}
	_ = os.WriteFile(path, []byte(val), 0644)
}
