package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"nothing-proxy/internal/domain"
)

// UsageStore manages persistent daily bandwidth records and proxy session logs.
type UsageStore struct {
	mu            sync.Mutex
	filePath      string
	data          domain.UsageStoreData
	activeSess    *domain.SessionRecord
	sessStartTime time.Time
	lastRxTotal   uint64
	lastTxTotal   uint64
	lastPersisted time.Time
}

var (
	globalUsageStore *UsageStore
	globalUsageOnce  sync.Once
)

// GetUsageStore returns the singleton UsageStore instance.
func GetUsageStore() *UsageStore {
	globalUsageOnce.Do(func() {
		globalUsageStore = NewUsageStore(UsageFile)
	})
	return globalUsageStore
}

// NewUsageStore initializes a UsageStore targeting path.
func NewUsageStore(path string) *UsageStore {
	store := &UsageStore{
		filePath: path,
	}
	store.loadLocked()
	return store
}

func (s *UsageStore) effectivePath() string {
	if s.filePath != "" {
		return s.filePath
	}
	if UsageFile != "" {
		return UsageFile
	}
	return filepath.Join(PersistDir, "usage.json")
}

func (s *UsageStore) loadLocked() {
	path := s.effectivePath()
	data, err := os.ReadFile(path)
	if err != nil {
		s.data = domain.UsageStoreData{
			Daily:    make([]domain.DailyUsage, 0),
			Sessions: make([]domain.SessionRecord, 0),
		}
		return
	}
	var loaded domain.UsageStoreData
	if err := json.Unmarshal(data, &loaded); err != nil {
		s.data = domain.UsageStoreData{
			Daily:    make([]domain.DailyUsage, 0),
			Sessions: make([]domain.SessionRecord, 0),
		}
		return
	}
	if loaded.Daily == nil {
		loaded.Daily = make([]domain.DailyUsage, 0)
	}
	if loaded.Sessions == nil {
		loaded.Sessions = make([]domain.SessionRecord, 0)
	}
	s.data = loaded
}

func (s *UsageStore) saveLocked() error {
	path := s.effectivePath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}

	// Cap daily history to 90 days
	if len(s.data.Daily) > 90 {
		sort.Slice(s.data.Daily, func(i, j int) bool {
			return s.data.Daily[i].Date > s.data.Daily[j].Date
		})
		s.data.Daily = s.data.Daily[:90]
	}

	// Cap session logs to 100 sessions
	if len(s.data.Sessions) > 100 {
		s.data.Sessions = s.data.Sessions[:100]
	}

	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, b, 0644)
	}
	s.lastPersisted = time.Now()
	return nil
}

// RecordSessionStart registers the commencement of a new proxy connection session.
func (s *UsageStore) RecordSessionStart(nodeName, proxyMode, stack string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.sessStartTime = now
	s.lastRxTotal = 0
	s.lastTxTotal = 0
	s.activeSess = &domain.SessionRecord{
		ID:        fmt.Sprintf("sess_%d", now.UnixNano()),
		StartedAt: now.Format(time.RFC3339),
		NodeName:  nodeName,
		ProxyMode: proxyMode,
		Stack:     stack,
	}
}

// UpdateActiveUsage incrementally incorporates traffic counter deltas into the active session and daily log.
func (s *UsageStore) UpdateActiveUsage(rxTotal, txTotal uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.activeSess == nil {
		return
	}

	var deltaRx, deltaTx uint64
	if rxTotal >= s.lastRxTotal {
		deltaRx = rxTotal - s.lastRxTotal
	}
	if txTotal >= s.lastTxTotal {
		deltaTx = txTotal - s.lastTxTotal
	}

	s.lastRxTotal = rxTotal
	s.lastTxTotal = txTotal

	s.activeSess.RxBytes += deltaRx
	s.activeSess.TxBytes += deltaTx
	s.activeSess.DurationSec = int64(time.Since(s.sessStartTime).Seconds())

	if deltaRx > 0 || deltaTx > 0 {
		s.addDailyUsageLocked(time.Now().Format("2006-01-02"), deltaRx, deltaTx)
	}

	if time.Since(s.lastPersisted) >= 15*time.Second {
		_ = s.saveLocked()
	}
}

// CloseActiveSession finalizes and logs the current proxy session.
func (s *UsageStore) CloseActiveSession(rxTotal, txTotal uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.activeSess == nil {
		return
	}

	var deltaRx, deltaTx uint64
	if rxTotal >= s.lastRxTotal {
		deltaRx = rxTotal - s.lastRxTotal
	}
	if txTotal >= s.lastTxTotal {
		deltaTx = txTotal - s.lastTxTotal
	}

	s.activeSess.RxBytes += deltaRx
	s.activeSess.TxBytes += deltaTx
	s.activeSess.EndedAt = time.Now().Format(time.RFC3339)
	s.activeSess.DurationSec = int64(time.Since(s.sessStartTime).Seconds())

	if deltaRx > 0 || deltaTx > 0 {
		s.addDailyUsageLocked(time.Now().Format("2006-01-02"), deltaRx, deltaTx)
	}

	// Prepend active session to history (newest first)
	s.data.Sessions = append([]domain.SessionRecord{*s.activeSess}, s.data.Sessions...)
	s.activeSess = nil
	_ = s.saveLocked()
}

func (s *UsageStore) addDailyUsageLocked(date string, rx, tx uint64) {
	found := false
	for i := range s.data.Daily {
		if s.data.Daily[i].Date == date {
			s.data.Daily[i].RxBytes += rx
			s.data.Daily[i].TxBytes += tx
			found = true
			break
		}
	}
	if !found {
		s.data.Daily = append(s.data.Daily, domain.DailyUsage{
			Date:    date,
			RxBytes: rx,
			TxBytes: tx,
		})
	}
}

// GetSummary compiles bandwidth aggregates for today, this week, and this month.
func (s *UsageStore) GetSummary() domain.UsageSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	todayStr := now.Format("2006-01-02")
	weekAgo := now.AddDate(0, 0, -7)
	monthAgo := now.AddDate(0, -1, 0)

	var todayRx, todayTx, weekRx, weekTx, monthRx, monthTx uint64

	// Copy daily entries sorted newest to oldest
	sortedDaily := make([]domain.DailyUsage, len(s.data.Daily))
	copy(sortedDaily, s.data.Daily)
	sort.Slice(sortedDaily, func(i, j int) bool {
		return sortedDaily[i].Date > sortedDaily[j].Date
	})

	for _, d := range sortedDaily {
		t, err := time.Parse("2006-01-02", d.Date)
		if err != nil {
			continue
		}
		if d.Date == todayStr {
			todayRx += d.RxBytes
			todayTx += d.TxBytes
		}
		if !t.Before(weekAgo) {
			weekRx += d.RxBytes
			weekTx += d.TxBytes
		}
		if !t.Before(monthAgo) {
			monthRx += d.RxBytes
			monthTx += d.TxBytes
		}
	}

	// If active session has uncommitted live bytes today, reflect them in summary
	if s.activeSess != nil {
		liveRx := s.activeSess.RxBytes
		liveTx := s.activeSess.TxBytes
		_ = liveRx
		_ = liveTx
	}

	sessionsCopy := make([]domain.SessionRecord, len(s.data.Sessions))
	copy(sessionsCopy, s.data.Sessions)

	return domain.UsageSummary{
		TodayRx:  todayRx,
		TodayTx:  todayTx,
		WeekRx:   weekRx,
		WeekTx:   weekTx,
		MonthRx:  monthRx,
		MonthTx:  monthTx,
		Daily:    sortedDaily,
		Sessions: sessionsCopy,
	}
}

// ClearHistory resets all logged daily and session bandwidth history.
func (s *UsageStore) ClearHistory() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.Daily = make([]domain.DailyUsage, 0)
	s.data.Sessions = make([]domain.SessionRecord, 0)
	return s.saveLocked()
}

// SetPath updates the target persistence path and reloads persisted history.
func (s *UsageStore) SetPath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.filePath = path
	s.activeSess = nil
	s.lastRxTotal = 0
	s.lastTxTotal = 0
	s.loadLocked()
}

