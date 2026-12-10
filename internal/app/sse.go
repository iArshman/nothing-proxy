package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type sseMessage struct {
	event string
	data  []byte
}

// SSEHub manages connected Server-Sent Events clients for real-time WebUI push updates.
type SSEHub struct {
	mu      sync.RWMutex
	clients map[chan sseMessage]struct{}
}

// NewSSEHub initializes an empty SSEHub.
func NewSSEHub() *SSEHub {
	return &SSEHub{
		clients: make(map[chan sseMessage]struct{}),
	}
}

// DefaultSSEHub is the process-wide SSE broker used by API handlers and background loops.
var DefaultSSEHub = NewSSEHub()

// Subscribe registers a new client channel with bounded buffering.
func (h *SSEHub) Subscribe() chan sseMessage {
	ch := make(chan sseMessage, 32)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe removes a client channel from the hub.
func (h *SSEHub) Unsubscribe(ch chan sseMessage) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// ClientCount returns the number of currently connected SSE listeners.
func (h *SSEHub) ClientCount() int {
	h.mu.RLock()
	n := len(h.clients)
	h.mu.RUnlock()
	return n
}

// Broadcast serializes payload as JSON and delivers it non-blockingly to all connected SSE clients.
func (h *SSEHub) Broadcast(event string, payload interface{}) {
	h.mu.RLock()
	if len(h.clients) == 0 {
		h.mu.RUnlock()
		return
	}
	h.mu.RUnlock()

	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := sseMessage{event: event, data: raw}

	h.mu.RLock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
			// Slow consumer: drop oldest-style by skipping to prevent blocking the daemon.
		}
	}
	h.mu.RUnlock()
}

// BroadcastSSE pushes an event to all connected WebUI SSE listeners.
func BroadcastSSE(event string, payload interface{}) {
	DefaultSSEHub.Broadcast(event, payload)
}

// BroadcastStatusSnapshot broadcasts the current engine/state summary to SSE clients.
func BroadcastStatusSnapshot() {
	if DefaultSSEHub.ClientCount() == 0 {
		return
	}
	BroadcastSSE("status", buildStatusPayload())
}

var sseBackgroundOnce sync.Once

// StartSSEBackgroundPush wires log streaming and periodic live traffic pushes for connected SSE clients.
func StartSSEBackgroundPush() {
	sseBackgroundOnce.Do(func() {
		LogSink.SetOnWrite(func(chunk []byte) {
			if DefaultSSEHub.ClientCount() == 0 {
				return
			}
			line := strings.TrimRight(string(chunk), "\r\n")
			if line == "" {
				return
			}
			BroadcastSSE("log", map[string]string{"text": line})
		})

		go func() {
			ticker := time.NewTicker(1500 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				if DefaultSSEHub.ClientCount() == 0 {
					continue
				}
				active, _ := IsEngineActive()
				if !active {
					continue
				}
				traffic := TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath)
				BroadcastSSE("traffic", map[string]interface{}{
					"running":    true,
					"uptime_sec": GetConnectedUptimeSec(),
					"traffic":    traffic,
				})
			}
		}()
	})
}

func handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Clear any server write deadline so the SSE stream stays open indefinitely.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(event string, raw []byte) bool {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Immediately push an authoritative initial status snapshot.
	if initBytes, err := json.Marshal(buildStatusPayload()); err == nil {
		if !writeEvent("status", initBytes) {
			return
		}
	}

	ch := DefaultSSEHub.Subscribe()
	defer DefaultSSEHub.Unsubscribe(ch)

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			if !writeEvent(msg.event, msg.data) {
				return
			}
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
