package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Subscription struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Prefix      string `json:"prefix"`
	Interval    int    `json:"interval"`
	Exclude     string `json:"exclude"`
	HealthCheck bool   `json:"healthCheck"`
	Enabled     bool   `json:"enabled"`
	NodeCount   int    `json:"nodeCount"`
	UpdatedAt   string `json:"updatedAt"`
}

type CustomNode struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
	YAML    string `json:"yaml"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
}

type CustomNodeGroup struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	URL       string `json:"url"`
	Interval  int    `json:"interval"`
	Tolerance int    `json:"tolerance"`
}

type RegionGroup struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Enabled bool   `json:"enabled"`
}

type MrsProvider struct {
	Key      string `json:"key"`
	Behavior string `json:"behavior"`
	URL      string `json:"url"`
}

type RuleModule struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Desc       string        `json:"desc"`
	Icon       string        `json:"icon"`
	GroupName  string        `json:"groupName"`
	Target     string        `json:"target"`
	Enabled    bool          `json:"enabled"`
	Locked     bool          `json:"locked"`
	Mrs        []MrsProvider `json:"mrs"`
	ExtraRules []string      `json:"extraRules"`
}

type CustomRule struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Target  string `json:"target"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
}

type HostEntry struct {
	ID      string `json:"id"`
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
}

type AdvancedParams struct {
	CnDNS              string `json:"cnDns"`
	RemoteDNS          string `json:"remoteDns"`
	UseHosts           bool   `json:"useHosts"`
	RespectRules       bool   `json:"respectRules"`
	PreferH3           bool   `json:"preferH3"`
	MixedPort          int    `json:"mixedPort"`
	MixedEnabled       bool   `json:"mixedEnabled"`
	AllowLan           bool   `json:"allowLan"`
	MixedAuthUser      string `json:"mixedAuthUser"`
	MixedAuthPass      string `json:"mixedAuthPass"`
	TproxyPort         int    `json:"tproxyPort"`
	DNSPort            int    `json:"dnsPort"`
	KeepAlive          int    `json:"keepAlive"`
	ExternalController string `json:"externalController"`
	TCPConcurrent      bool   `json:"tcpConcurrent"`
	UnifiedDelay       bool   `json:"unifiedDelay"`
	IPv6               bool   `json:"ipv6"`
	GeoAutoUpdate      bool   `json:"geoAutoUpdate"`
	SkipDomain         string `json:"skipDomain"`
	ExtraYAML          string `json:"extraYaml"`
	SnifferEnabled     bool   `json:"snifferEnabled"`
	OverrideDest       bool   `json:"overrideDestination"`
	LogLevel           string `json:"logLevel"`
}

type AIConfig struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"baseUrl"`
	APIKey   string `json:"apiKey"`
	Model    string `json:"model"`
	UseProxy bool   `json:"useProxy"`
}

type PanelState struct {
	Subscriptions        []Subscription  `json:"subscriptions"`
	CustomNodes          []CustomNode    `json:"customNodes"`
	CustomNodeGroup      CustomNodeGroup `json:"customNodeGroup"`
	RegionGroups         []RegionGroup   `json:"regionGroups"`
	FinalPolicy          string          `json:"finalPolicy"`
	MainGroupMode        string          `json:"mainGroupMode"`
	RuleModules          []RuleModule    `json:"ruleModules"`
	CustomRules          []CustomRule    `json:"customRules"`
	Hosts                []HostEntry     `json:"hosts"`
	AdvancedParams       AdvancedParams  `json:"advancedParams"`
	AIConfig             AIConfig        `json:"aiConfig"`
	ScriptEnabled        bool            `json:"scriptEnabled"`
	ScriptSource         string          `json:"scriptSource"`
	ScriptCode           string          `json:"scriptCode"`
	ScriptRemoteURL      string          `json:"scriptRemoteUrl"`
	ScriptRemoteInterval int             `json:"scriptRemoteInterval"`
	ScriptRemoteSyncedAt string          `json:"scriptRemoteSyncedAt"`
	ScriptRemoteCode     string          `json:"scriptRemoteCode"`
}

type SnapshotMeta struct {
	ID   string `json:"id"`
	Time string `json:"time"`
	Note string `json:"note"`
}

func DefaultState() *PanelState {
	return &PanelState{
		Subscriptions: []Subscription{},
		CustomNodes:   []CustomNode{},
		CustomNodeGroup: CustomNodeGroup{
			Name:      "自建节点",
			Type:      "select",
			URL:       "https://www.gstatic.com/generate_204",
			Interval:  300,
			Tolerance: 50,
		},
		RegionGroups: []RegionGroup{
			{ID: "香港节点", Pattern: `(?i)港|HK|Hong\s?Kong`, Enabled: true},
			{ID: "日本节点", Pattern: `(?i)日|JP|Tokyo|Osaka|Japan`, Enabled: true},
			{ID: "新加坡节点", Pattern: `(?i)新|坡|SG|Singapore`, Enabled: true},
			{ID: "台湾节点", Pattern: `(?i)台|TW|Taiwan`, Enabled: true},
			{ID: "美国节点", Pattern: `(?i)美|US|United\s?States|America`, Enabled: true},
			{ID: "韩国节点", Pattern: `(?i)韩|KR|Korea|Seoul`, Enabled: true},
		},
		FinalPolicy:   "Proxies",
		MainGroupMode: "select",
		RuleModules: []RuleModule{
			{
				ID: "github_docker", Name: "GitHub 与容器镜像", Desc: "github.com、ghcr.io 与 Docker Hub 独立分流",
				Icon: `<path d="M6 3v12"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>`,
				GroupName: "GitHub/Docker", Target: "日本节点", Enabled: true, Locked: false,
				Mrs: []MrsProvider{{Key: "github_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs"}},
				ExtraRules: []string{
					"DOMAIN-SUFFIX,ghcr.io,GitHub/Docker",
					"DOMAIN-SUFFIX,pkg-containers.githubusercontent.com,GitHub/Docker",
					"DOMAIN-SUFFIX,docker.io,GitHub/Docker",
					"DOMAIN-SUFFIX,docker.com,GitHub/Docker",
					"RULE-SET,github_domain,GitHub/Docker",
				},
			},
			{
				ID: "ai", Name: "AI 大模型服务", Desc: "OpenAI / Claude / Gemini 集中锁定出口防风控",
				Icon: `<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/>`,
				GroupName: "AI", Target: "美国节点", Enabled: true, Locked: false,
				Mrs:        []MrsProvider{{Key: "ai_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"}},
				ExtraRules: []string{"RULE-SET,ai_domain,AI"},
			},
			{
				ID: "google", Name: "Google 服务", Desc: "搜索、Play 商店、Scholar 与常用谷歌域名",
				Icon: `<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 0 1 0 18"/>`,
				GroupName: "Google", Target: "Proxies", Enabled: true, Locked: false,
				Mrs:        []MrsProvider{{Key: "google_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs"}},
				ExtraRules: []string{"RULE-SET,google_domain,Google"},
			},
			{
				ID: "media", Name: "国际流媒体", Desc: "YouTube / Netflix / Disney+ 解锁归口组",
				Icon: `<polygon points="5 3 19 12 5 21 5 3"/>`,
				GroupName: "Media", Target: "新加坡节点", Enabled: true, Locked: false,
				Mrs: []MrsProvider{
					{Key: "youtube_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs"},
					{Key: "netflix_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs"},
				},
				ExtraRules: []string{"RULE-SET,youtube_domain,Media", "RULE-SET,netflix_domain,Media"},
			},
			{
				ID: "telegram", Name: "Telegram", Desc: "官方域名与 IP CIDR (no-resolve) 低延迟直达",
				Icon: `<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/>`,
				GroupName: "Telegram", Target: "新加坡节点", Enabled: true, Locked: false,
				Mrs:        []MrsProvider{{Key: "telegram_ip", Behavior: "ipcidr", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"}},
				ExtraRules: []string{"RULE-SET,telegram_ip,Telegram,no-resolve"},
			},
			{
				ID: "pt", Name: "PT 与下载优化", Desc: "Tracker 强制直连省流量，PT 站点独立可选",
				Icon: `<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>`,
				GroupName: "PT", Target: "Direct", Enabled: true, Locked: false,
				Mrs:        []MrsProvider{{Key: "category_pt", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-pt.mrs"}},
				ExtraRules: []string{"DOMAIN-KEYWORD,tracker,Direct", "RULE-SET,category_pt,PT"},
			},
			{
				ID: "ads", Name: "广告与追踪拦截", Desc: "category-ads-all 规则集（默认关闭防误杀）",
				Icon: `<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>`,
				GroupName: "REJECT", Target: "REJECT", Enabled: false, Locked: false,
				Mrs:        []MrsProvider{{Key: "ads_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"}},
				ExtraRules: []string{"RULE-SET,ads_domain,REJECT"},
			},
			{
				ID: "cn_direct", Name: "国内白名单与局域网直连", Desc: "private + geosite:cn + geoip:cn（必选常驻保护）",
				Icon: `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
				GroupName: "Direct", Target: "Direct", Enabled: true, Locked: true,
				Mrs: []MrsProvider{
					{Key: "private_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"},
					{Key: "cn_domain", Behavior: "domain", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"},
					{Key: "cn_ip", Behavior: "ipcidr", URL: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"},
				},
				ExtraRules: []string{
					"DST-PORT,123,Direct",
					"RULE-SET,private_domain,Direct",
					"RULE-SET,cn_domain,Direct",
					"RULE-SET,cn_ip,Direct,no-resolve",
				},
			},
		},
		CustomRules: []CustomRule{
			{ID: "cr-1", Type: "DOMAIN-SUFFIX", Pattern: "push.apple.com", Target: "Direct", Note: "苹果推送直连不嗅探", Enabled: true},
			{ID: "cr-2", Type: "DOMAIN-SUFFIX", Pattern: "gh-proxy.com", Target: "Direct", Note: "国内加速镜像直连", Enabled: true},
			{ID: "cr-3", Type: "DOMAIN-SUFFIX", Pattern: "ghcr.io", Target: "GitHub/Docker", Note: "容器镜像固定高速组", Enabled: true},
			{ID: "cr-4", Type: "IP-CIDR", Pattern: "10.1.0.0/16", Target: "Direct", Note: "内网及 WireGuard 网段直连", Enabled: true},
		},
		Hosts: []HostEntry{
			{ID: "h-1", Domain: "router.lan", IP: "10.1.1.1", Note: "RouterOS 主路由", Enabled: true},
			{ID: "h-2", Domain: "gw.lan", IP: "10.1.1.80", Note: "mihomo-gw 旁路由面板", Enabled: true},
			{ID: "h-3", Domain: "nas.lan", IP: "10.1.1.200", Note: "绿联 NAS 宿主机", Enabled: true},
		},
		AdvancedParams: AdvancedParams{
			CnDNS:              "https://223.5.5.5/dns-query, https://1.12.12.12/dns-query",
			RemoteDNS:          "https://1.1.1.1/dns-query#Proxies, https://8.8.8.8/dns-query#Proxies",
			UseHosts:           true,
			RespectRules:       true,
			PreferH3:           false,
			MixedPort:          7890,
			MixedEnabled:       true,
			AllowLan:           true,
			MixedAuthUser:      "",
			MixedAuthPass:      "",
			TproxyPort:         7896,
			DNSPort:            53,
			KeepAlive:          15,
			ExternalController: "0.0.0.0:9090",
			TCPConcurrent:      true,
			UnifiedDelay:       true,
			IPv6:               false,
			GeoAutoUpdate:      true,
			SkipDomain:         "Mijia Cloud\n+.push.apple.com\n+.lan",
			ExtraYAML:          "",
			SnifferEnabled:     true,
			OverrideDest:       true,
			LogLevel:           "info",
		},
		ScriptEnabled: true,
		ScriptSource:  "local",
		ScriptCode: strings.Join([]string{
			"// FlClash / Clash Verge 风格覆写脚本：必须定义 main(config) 并返回 config",
			"function main(config) {",
			"  config.rules = config.rules || [];",
			"  config.hosts = config.hosts || {};",
			"",
			"  const extraTopRules = [",
			`    "DOMAIN-SUFFIX,ghproxy.net,Direct",`,
			`    "DOMAIN-SUFFIX,mirror.ghproxy.com,Direct"`,
			"  ];",
			"  config.rules.unshift(...extraTopRules);",
			`  config.hosts["panel.lan"] = "10.1.1.80";`,
			"",
			`  console.log("已启用订阅数:", Object.keys(config["proxy-providers"] || {}).length);`,
			`  console.log("总策略组:", (config["proxy-groups"] || []).length, "总规则数:", config.rules.length);`,
			"  return config;",
			"}",
		}, "\n"),
		ScriptRemoteURL:      "",
		ScriptRemoteInterval: 86400,
		ScriptRemoteSyncedAt: "尚未拉取",
		ScriptRemoteCode:     "// 填写远程脚本 URL 并点击「拉取并预览」\nfunction main(config) {\n  return config;\n}\n",
		AIConfig: AIConfig{
			Provider: "openai",
			BaseURL:  "https://api.openai.com/v1",
			Model:    "gpt-4o-mini",
			UseProxy: true,
		},
	}
}

type Store struct {
	mu          sync.RWMutex
	dataDir     string
	statePath   string
	configPath  string
	snapDir     string
	snapIdxPath string
	state       *PanelState
	snapshots   []SnapshotMeta
}

func NewStore(dataDir string) (*Store, error) {
	s := &Store{
		dataDir:     dataDir,
		statePath:   filepath.Join(dataDir, "panel", "state.json"),
		configPath:  filepath.Join(dataDir, "mihomo", "config.yaml"),
		snapDir:     filepath.Join(dataDir, "snapshots"),
		snapIdxPath: filepath.Join(dataDir, "snapshots", "index.json"),
	}
	for _, dir := range []string{
		filepath.Dir(s.statePath),
		filepath.Dir(s.configPath),
		s.snapDir,
		filepath.Join(dataDir, "mihomo", "proxy_providers"),
		filepath.Join(dataDir, "mihomo", "rules"),
		filepath.Join(dataDir, "bin", "backups"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := DefaultState()
	if raw, err := os.ReadFile(s.statePath); err == nil {
		_ = json.Unmarshal(raw, st)
	}
	if st.AdvancedParams.MixedPort == 0 {
		st.AdvancedParams.MixedPort = 7890
	}
	if st.AdvancedParams.TproxyPort == 0 {
		st.AdvancedParams.TproxyPort = 7896
	}
	if st.AdvancedParams.DNSPort == 0 {
		st.AdvancedParams.DNSPort = 53
	}
	if st.AdvancedParams.ExternalController == "" {
		st.AdvancedParams.ExternalController = "0.0.0.0:9090"
	}
	if st.AdvancedParams.LogLevel == "" {
		st.AdvancedParams.LogLevel = "info"
	}
	if st.CustomNodes == nil {
		st.CustomNodes = []CustomNode{}
	}
	if strings.TrimSpace(st.CustomNodeGroup.Name) == "" {
		st.CustomNodeGroup.Name = "自建节点"
	}
	if st.CustomNodeGroup.Type == "" {
		st.CustomNodeGroup.Type = "select"
	}
	if st.CustomNodeGroup.URL == "" {
		st.CustomNodeGroup.URL = "https://www.gstatic.com/generate_204"
	}
	if st.CustomNodeGroup.Interval <= 0 {
		st.CustomNodeGroup.Interval = 300
	}
	if st.CustomNodeGroup.Tolerance <= 0 {
		st.CustomNodeGroup.Tolerance = 50
	}
	if strings.TrimSpace(st.AIConfig.Provider) == "" {
		st.AIConfig.Provider = "openai"
	}
	if strings.TrimSpace(st.AIConfig.BaseURL) == "" && strings.TrimSpace(st.AIConfig.Model) == "" && strings.TrimSpace(st.AIConfig.APIKey) == "" {
		st.AIConfig.UseProxy = true
	}
	s.state = st
	_ = s.saveStateLocked()

	if raw, err := os.ReadFile(s.snapIdxPath); err == nil {
		_ = json.Unmarshal(raw, &s.snapshots)
	}
	return nil
}

func (s *Store) saveStateLocked() error {
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.statePath, b, 0o644)
}

func (s *Store) GetState() PanelState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.state)
	var cp PanelState
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (s *Store) SaveState(next PanelState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = &next
	return s.saveStateLocked()
}

func (s *Store) ConfigPath() string {
	return s.configPath
}

func (s *Store) MihomoDir() string {
	return filepath.Dir(s.configPath)
}

func (s *Store) DataDir() string {
	return s.dataDir
}

func (s *Store) ReadConfigYAML() (string, error) {
	b, err := os.ReadFile(s.configPath)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *Store) WriteConfigYAML(content string) error {
	return os.WriteFile(s.configPath, []byte(content), 0o644)
}

func (s *Store) ListSnapshots() []SnapshotMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SnapshotMeta, len(s.snapshots))
	copy(out, s.snapshots)
	return out
}

func (s *Store) CreateSnapshot(note string, yamlText string) (SnapshotMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if yamlText == "" {
		if b, err := os.ReadFile(s.configPath); err == nil {
			yamlText = string(b)
		}
	}
	now := time.Now()
	meta := SnapshotMeta{
		ID:   fmt.Sprintf("snap-%d", now.UnixMilli()),
		Time: now.Format("2006-01-02 15:04:05"),
		Note: note,
	}
	if meta.Note == "" {
		meta.Note = "手动创建的配置快照"
	}
	if err := os.WriteFile(filepath.Join(s.snapDir, meta.ID+".yaml"), []byte(yamlText), 0o644); err != nil {
		return SnapshotMeta{}, err
	}
	s.snapshots = append([]SnapshotMeta{meta}, s.snapshots...)
	if len(s.snapshots) > 30 {
		for _, old := range s.snapshots[30:] {
			_ = os.Remove(filepath.Join(s.snapDir, old.ID+".yaml"))
		}
		s.snapshots = s.snapshots[:30]
	}
	idxRaw, _ := json.MarshalIndent(s.snapshots, "", "  ")
	_ = os.WriteFile(s.snapIdxPath, idxRaw, 0o644)
	return meta, nil
}

func (s *Store) ReadSnapshot(id string) (SnapshotMeta, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, item := range s.snapshots {
		if item.ID == id {
			b, err := os.ReadFile(filepath.Join(s.snapDir, id+".yaml"))
			if err != nil {
				return SnapshotMeta{}, "", err
			}
			return item, string(b), nil
		}
	}
	// Fallback check sorted files if index missing
	files, _ := filepath.Glob(filepath.Join(s.snapDir, "*.yaml"))
	sort.Strings(files)
	for _, f := range files {
		if strings.TrimSuffix(filepath.Base(f), ".yaml") == id {
			b, err := os.ReadFile(f)
			if err != nil {
				return SnapshotMeta{}, "", err
			}
			return SnapshotMeta{ID: id, Time: "-", Note: "快照文件"}, string(b), nil
		}
	}
	return SnapshotMeta{}, "", fmt.Errorf("snapshot %s not found", id)
}
