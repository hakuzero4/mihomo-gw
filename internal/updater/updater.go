package updater

import (
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mihomo-gw/internal/core"
)

type ComponentStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"hasUpdate"`
	Detail    string `json:"detail"`
}

type BackupInfo struct {
	Version string `json:"version"`
	Date    string `json:"date"`
	Size    string `json:"size"`
	Active  bool   `json:"active"`
}

type CheckResponse struct {
	Components []ComponentStatus `json:"components"`
	Backups    []BackupInfo      `json:"backups"`
}

type cachedCheck struct {
	resp      CheckResponse
	fetchedAt time.Time
}

type Manager struct {
	dataDir    string
	mixedPort  int
	coreMgr    *core.Manager
	cacheMu    sync.RWMutex
	checkCache map[string]cachedCheck
	cacheTTL   time.Duration
}

func NewManager(dataDir string, mixedPort int, coreMgr *core.Manager) *Manager {
	if mixedPort == 0 {
		mixedPort = 7890
	}
	return &Manager{
		dataDir:    dataDir,
		mixedPort:  mixedPort,
		coreMgr:    coreMgr,
		checkCache: make(map[string]cachedCheck),
		cacheTTL:   10 * time.Minute,
	}
}

func (m *Manager) invalidateCheckCache() {
	m.cacheMu.Lock()
	m.checkCache = make(map[string]cachedCheck)
	m.cacheMu.Unlock()
}

func (m *Manager) httpClient(useProxy bool, timeout time.Duration) *http.Client {
	tr := &http.Transport{}
	if useProxy {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", m.mixedPort)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func (m *Manager) fetchJSON(rawURL string, target any) error {
	for _, useProxy := range []bool{true, false} {
		req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		req.Header.Set("User-Agent", "mihomo-gw-updater/1.0")
		resp, err := m.httpClient(useProxy, 4*time.Second).Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode == 200 {
			err = json.NewDecoder(resp.Body).Decode(target)
			resp.Body.Close()
			if err == nil {
				return nil
			}
		} else {
			resp.Body.Close()
		}
	}
	return fmt.Errorf("request failed for %s", rawURL)
}

func (m *Manager) downloadFile(rawURL, dstPath string) error {
	var lastErr error
	for _, useProxy := range []bool{true, false} {
		req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		req.Header.Set("User-Agent", "mihomo-gw-updater/1.0")
		resp, err := m.httpClient(useProxy, 60*time.Second).Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		out, err := os.Create(dstPath)
		if err != nil {
			resp.Body.Close()
			return err
		}
		_, err = io.Copy(out, resp.Body)
		out.Close()
		resp.Body.Close()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("download failed")
	}
	return lastErr
}

func (m *Manager) ListBackups() []BackupInfo {
	curVer := m.coreMgr.Version()
	var curSize string
	if st, err := os.Stat(m.coreMgr.BinPath()); err == nil {
		curSize = fmt.Sprintf("%.1f MB", float64(st.Size())/(1024*1024))
	}
	list := []BackupInfo{
		{Version: curVer, Date: "当前运行版本", Size: curSize, Active: true},
	}

	bkDir := filepath.Join(m.dataDir, "bin", "backups")
	entries, _ := os.ReadDir(bkDir)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() > entries[j].Name()
	})
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "mihomo-") {
			continue
		}
		info, _ := e.Info()
		ver := strings.TrimPrefix(e.Name(), "mihomo-")
		if ver == curVer {
			continue
		}
		sz := "-"
		dt := "历史备份"
		if info != nil {
			sz = fmt.Sprintf("%.1f MB", float64(info.Size())/(1024*1024))
			dt = info.ModTime().Format("2006-01-02 15:04") + " 备份"
		}
		list = append(list, BackupInfo{Version: ver, Date: dt, Size: sz, Active: false})
	}
	return list
}

func (m *Manager) Check(channel string) CheckResponse {
	return m.CheckWithOptions(channel, false)
}

func (m *Manager) localMeta() (curCore, curZash, geoDate, today string) {
	curCore = m.coreMgr.Version()
	curZash = "内置"
	if b, err := os.ReadFile(filepath.Join(m.dataDir, "mihomo", "ui", ".version")); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			curZash = s
		}
	}
	geoDate = "未下载"
	if st, err := os.Stat(filepath.Join(m.dataDir, "mihomo", "geoip.dat")); err == nil {
		geoDate = st.ModTime().Format("2006-01-02")
	}
	today = time.Now().Format("2006-01-02")
	return curCore, curZash, geoDate, today
}

func (m *Manager) CheckWithOptions(channel string, forceRefresh bool) CheckResponse {
	if channel == "" {
		channel = "stable"
	}

	if !forceRefresh {
		m.cacheMu.RLock()
		cached, ok := m.checkCache[channel]
		ttl := m.cacheTTL
		m.cacheMu.RUnlock()
		if ok && time.Since(cached.fetchedAt) < ttl {
			curCore, curZash, geoDate, today := m.localMeta()
			comps := make([]ComponentStatus, len(cached.resp.Components))
			copy(comps, cached.resp.Components)
			for i := range comps {
				switch comps[i].ID {
				case "mihomo":
					comps[i].Current = curCore
					comps[i].HasUpdate = comps[i].Latest != curCore && comps[i].Latest != ""
				case "zashboard":
					comps[i].Current = curZash
					comps[i].HasUpdate = comps[i].Latest != curZash && comps[i].Latest != ""
				case "geodata":
					comps[i].Current = geoDate
					comps[i].Latest = today
					comps[i].HasUpdate = geoDate != today
				}
			}
			return CheckResponse{
				Components: comps,
				Backups:    m.ListBackups(),
			}
		}
	}

	curCore, curZash, geoDate, today := m.localMeta()
	latestCore := curCore
	latestZash := curZash

	coreAPI := "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
	if channel == "alpha" {
		coreAPI = "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha"
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var rel struct {
			TagName string `json:"tag_name"`
			Name    string `json:"name"`
		}
		if err := m.fetchJSON(coreAPI, &rel); err == nil {
			if channel == "alpha" && rel.Name != "" {
				latestCore = strings.TrimSpace(rel.Name)
			} else if rel.TagName != "" {
				latestCore = strings.TrimSpace(rel.TagName)
			}
		}
	}()
	go func() {
		defer wg.Done()
		var zRel struct {
			TagName string `json:"tag_name"`
		}
		if err := m.fetchJSON("https://api.github.com/repos/Zephyruso/zashboard/releases/latest", &zRel); err == nil && zRel.TagName != "" {
			latestZash = strings.TrimSpace(zRel.TagName)
		}
	}()
	wg.Wait()

	resp := CheckResponse{
		Components: []ComponentStatus{
			{
				ID:        "mihomo",
				Name:      "mihomo 核心",
				Current:   curCore,
				Latest:    latestCore,
				HasUpdate: latestCore != curCore && latestCore != "",
				Detail:    "Mihomo Meta linux/amd64 · 更新自动保留备份",
			},
			{
				ID:        "zashboard",
				Name:      "Zashboard 面板",
				Current:   curZash,
				Latest:    latestZash,
				HasUpdate: latestZash != curZash && latestZash != "",
				Detail:    "静态文件托管于 /ui，日常选节点/看连接",
			},
			{
				ID:        "geodata",
				Name:      "GeoIP / GeoSite",
				Current:   geoDate,
				Latest:    today,
				HasUpdate: geoDate != today,
				Detail:    "MetaCubeX/meta-rules-dat",
			},
			{
				ID:        "providers",
				Name:      "订阅与规则集刷新",
				Current:   "运行中同步",
				Latest:    "按需刷新",
				HasUpdate: false,
				Detail:    "通知 mihomo API 立即拉取全部 proxy/rule providers",
			},
		},
		Backups: m.ListBackups(),
	}

	m.cacheMu.Lock()
	m.checkCache[channel] = cachedCheck{resp: resp, fetchedAt: time.Now()}
	m.cacheMu.Unlock()

	return resp
}

func (m *Manager) Apply(id, channel string) ([]string, error) {
	var logs []string
	add := func(s string) { logs = append(logs, s) }

	switch id {
	case "providers":
		add("正在通过 mihomo 控制器刷新 proxy-providers 与 rule-providers...")
		if err := m.coreMgr.UpgradeProviders(); err != nil {
			return logs, err
		}
		add("订阅与规则集刷新指令已下发完成")
		return logs, nil

	case "geodata":
		add("开始下载最新 geoip.dat 与 geosite.dat...")
		geoipDst := filepath.Join(m.dataDir, "mihomo", "geoip.dat")
		geositeDst := filepath.Join(m.dataDir, "mihomo", "geosite.dat")
		if err := m.downloadFile("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat", geoipDst+".tmp"); err != nil {
			return logs, err
		}
		_ = os.Rename(geoipDst+".tmp", geoipDst)
		if err := m.downloadFile("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat", geositeDst+".tmp"); err == nil {
			_ = os.Rename(geositeDst+".tmp", geositeDst)
		}
		add("GeoData 更新完成，正在热重载 mihomo...")
		_ = m.coreMgr.Reload()
		m.invalidateCheckCache()
		return logs, nil

	case "zashboard":
		add("正在从 GitHub 下载最新 Zashboard dist.zip...")
		zipTmp := filepath.Join(m.dataDir, "zashboard-dist.zip")
		defer os.Remove(zipTmp)
		if err := m.downloadFile("https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip", zipTmp); err != nil {
			return logs, err
		}
		uiDir := filepath.Join(m.dataDir, "mihomo", "ui")
		if err := unzipDir(zipTmp, uiDir); err != nil {
			return logs, err
		}
		var zRel struct {
			TagName string `json:"tag_name"`
		}
		if m.fetchJSON("https://api.github.com/repos/Zephyruso/zashboard/releases/latest", &zRel) == nil && zRel.TagName != "" {
			_ = os.WriteFile(filepath.Join(uiDir, ".version"), []byte(zRel.TagName), 0o644)
		}
		add("Zashboard 静态文件替换完成")
		m.invalidateCheckCache()
		return logs, nil

	case "mihomo":
		coreAPI := "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
		if channel == "alpha" {
			coreAPI = "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha"
		}
		var rel struct {
			TagName string `json:"tag_name"`
			Assets  []struct {
				Name               string `json:"name"`
				BrowserDownloadURL string `json:"browser_download_url"`
			} `json:"assets"`
		}
		if err := m.fetchJSON(coreAPI, &rel); err != nil {
			return logs, err
		}
		dlURL := ""
		for _, a := range rel.Assets {
			if strings.HasPrefix(a.Name, "mihomo-linux-amd64-v") && strings.HasSuffix(a.Name, ".gz") && !strings.Contains(a.Name, "compatible") && !strings.Contains(a.Name, "go") {
				dlURL = a.BrowserDownloadURL
				break
			}
		}
		if dlURL == "" {
			for _, a := range rel.Assets {
				if strings.HasPrefix(a.Name, "mihomo-linux-amd64-") && strings.HasSuffix(a.Name, ".gz") {
					dlURL = a.BrowserDownloadURL
					break
				}
			}
		}
		if dlURL == "" {
			return logs, fmt.Errorf("未找到 linux-amd64 .gz 资源")
		}
		add("1/4 下载: " + dlURL)
		gzTmp := m.coreMgr.BinPath() + ".new.gz"
		newBin := m.coreMgr.BinPath() + ".new"
		defer os.Remove(gzTmp)
		defer os.Remove(newBin)
		if err := m.downloadFile(dlURL, gzTmp); err != nil {
			return logs, err
		}
		if err := gunzipFile(gzTmp, newBin); err != nil {
			return logs, err
		}
		_ = os.Chmod(newBin, 0o755)
		add("2/4 校验新内核版本与当前配置兼容性...")
		if out, err := exec.Command(newBin, "-v").CombinedOutput(); err != nil {
			return logs, fmt.Errorf("新二进制无法运行: %v (%s)", err, string(out))
		}
		if out, err := exec.Command(newBin, "-t", "-d", filepath.Join(m.dataDir, "mihomo"), "-f", filepath.Join(m.dataDir, "mihomo", "config.yaml")).CombinedOutput(); err != nil {
			return logs, fmt.Errorf("新内核配置校验失败: %v (%s)", err, string(out))
		}

		// Backup current
		oldVer := m.coreMgr.Version()
		bkPath := filepath.Join(m.dataDir, "bin", "backups", "mihomo-"+oldVer)
		_ = copyBin(m.coreMgr.BinPath(), bkPath)
		m.pruneBackups(3)
		add("3/4 已备份旧版本至 " + filepath.Base(bkPath))

		// Replace & restart
		m.coreMgr.Stop()
		if err := os.Rename(newBin, m.coreMgr.BinPath()); err != nil {
			_ = m.coreMgr.Start()
			return logs, err
		}
		m.coreMgr.RefreshVersion()
		if err := m.coreMgr.Start(); err != nil {
			return logs, err
		}
		add("4/4 替换完成并已平滑重启至 " + m.coreMgr.Version())
		m.invalidateCheckCache()
		return logs, nil
	}
	return logs, fmt.Errorf("未知组件: %s", id)
}

func (m *Manager) Rollback(ver string) error {
	bkPath := filepath.Join(m.dataDir, "bin", "backups", "mihomo-"+ver)
	if _, err := os.Stat(bkPath); err != nil {
		return fmt.Errorf("备份版本 %s 不存在", ver)
	}
	tmp := m.coreMgr.BinPath() + ".rb"
	if err := copyBin(bkPath, tmp); err != nil {
		return err
	}
	m.coreMgr.Stop()
	if err := os.Rename(tmp, m.coreMgr.BinPath()); err != nil {
		_ = m.coreMgr.Start()
		return err
	}
	m.coreMgr.RefreshVersion()
	if err := m.coreMgr.Start(); err != nil {
		return err
	}
	m.invalidateCheckCache()
	return nil
}

func (m *Manager) pruneBackups(keep int) {
	bkDir := filepath.Join(m.dataDir, "bin", "backups")
	entries, _ := os.ReadDir(bkDir)
	var files []os.FileInfo
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "mihomo-") {
			if info, err := e.Info(); err == nil {
				files = append(files, info)
			}
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].ModTime().After(files[j].ModTime())
	})
	for i := keep; i < len(files); i++ {
		_ = os.Remove(filepath.Join(bkDir, files[i].Name()))
	}
}

func copyBin(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func gunzipFile(gzPath, dstPath string) error {
	f, err := os.Open(gzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer zr.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, zr)
	return err
}

func unzipDir(zipPath, dstDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	_ = os.MkdirAll(dstDir, 0o755)
	for _, f := range r.File {
		name := strings.TrimPrefix(f.Name, "dist/")
		if name == "" {
			continue
		}
		target := filepath.Join(dstDir, name)
		if !strings.HasPrefix(filepath.Clean(target), filepath.Clean(dstDir)) {
			continue
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(target), 0o755)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
