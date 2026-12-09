package updater

import (
	"testing"
	"time"

	"mihomo-gw/internal/core"
)

func TestUpdaterCheckCacheHitAndInvalidate(t *testing.T) {
	dir := t.TempDir()
	coreMgr, err := core.NewManager(dir, "")
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	mgr := NewManager(dir, 7890, coreMgr)

	// Pre-populate cache to test fast cache hit without external network requests.
	mgr.cacheMu.Lock()
	mgr.checkCache["stable"] = cachedCheck{
		fetchedAt: time.Now(),
		resp: CheckResponse{
			Components: []ComponentStatus{
				{ID: "mihomo", Name: "mihomo 核心", Current: "old", Latest: "v9.9.9", HasUpdate: true},
				{ID: "zashboard", Name: "Zashboard 面板", Current: "内置", Latest: "v2.5.1", HasUpdate: true},
				{ID: "geodata", Name: "GeoIP / GeoSite", Current: "2020-01-01", Latest: "2020-01-01", HasUpdate: false},
			},
		},
	}
	mgr.cacheMu.Unlock()

	start := time.Now()
	res := mgr.CheckWithOptions("stable", false)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected cache hit under 200ms, took %s", elapsed)
	}
	if len(res.Components) != 3 {
		t.Fatalf("expected 3 cached components, got %d", len(res.Components))
	}
	if res.Components[0].Latest != "v9.9.9" || !res.Components[0].HasUpdate {
		t.Fatalf("unexpected cached mihomo entry: %+v", res.Components[0])
	}

	mgr.invalidateCheckCache()
	mgr.cacheMu.RLock()
	cnt := len(mgr.checkCache)
	mgr.cacheMu.RUnlock()
	if cnt != 0 {
		t.Fatalf("expected cache empty after invalidate, got %d", cnt)
	}
}
