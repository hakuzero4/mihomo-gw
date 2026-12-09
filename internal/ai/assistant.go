package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"mihomo-gw/internal/config"
)

type ResolvedConfig struct {
	Provider string
	BaseURL  string
	APIKey   string
	Model    string
	UseProxy bool
	FromEnv  bool
}

type PublicConfig struct {
	Provider     string `json:"provider"`
	BaseURL      string `json:"baseUrl"`
	Model        string `json:"model"`
	UseProxy     bool   `json:"useProxy"`
	HasAPIKey    bool   `json:"hasApiKey"`
	APIKeyMasked string `json:"apiKeyMasked"`
	Configured   bool   `json:"configured"`
	FromEnv      bool   `json:"fromEnv"`
}

type ScriptEditRequest struct {
	Prompt      string
	CurrentCode string
	State       *config.PanelState
}

type ScriptEditResult struct {
	Ok         bool                   `json:"ok"`
	Code       string                 `json:"code"`
	Summary    string                 `json:"summary"`
	DryRun     config.ScriptRunResult `json:"dryRun"`
	Repaired   bool                   `json:"repaired"`
	DurationMs float64                `json:"durationMs"`
	Model      string                 `json:"model"`
	Provider   string                 `json:"provider"`
}

var (
	codeFenceRe = regexp.MustCompile("(?s)```(?:javascript|js|json)?\\s*\\n([\\s\\S]*?)\\n?```")
	trailingRe  = regexp.MustCompile(`/+$`)
)

// MaskKey masks an API key while preserving at most four leading and trailing characters.
func MaskKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "****"
	}
	return k[:4] + "****" + k[len(k)-4:]
}

func NormalizeProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "anthropic", "claude":
		return "anthropic"
	default:
		return "openai"
	}
}

// ResolveConfig resolves effective AI settings from PanelState with environment variable fallbacks.
func ResolveConfig(st *config.PanelState) ResolvedConfig {
	var cfg config.AIConfig
	if st != nil {
		cfg = st.AIConfig
	}

	provider := strings.TrimSpace(cfg.Provider)
	if provider == "" {
		provider = strings.TrimSpace(os.Getenv("AI_PROVIDER"))
	}
	provider = NormalizeProvider(provider)

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("AI_BASE_URL"))
	}
	if baseURL == "" {
		if provider == "anthropic" {
			baseURL = "https://api.anthropic.com"
		} else {
			baseURL = "https://api.openai.com/v1"
		}
	}
	baseURL = trailingRe.ReplaceAllString(baseURL, "")

	apiKey := strings.TrimSpace(cfg.APIKey)
	fromEnv := false
	if apiKey == "" {
		if envKey := strings.TrimSpace(os.Getenv("AI_API_KEY")); envKey != "" {
			apiKey = envKey
			fromEnv = true
		}
	}

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = strings.TrimSpace(os.Getenv("AI_MODEL"))
	}
	if model == "" {
		if provider == "anthropic" {
			model = "claude-sonnet-4-5"
		} else {
			model = "gpt-4o-mini"
		}
	}

	return ResolvedConfig{
		Provider: provider,
		BaseURL:  baseURL,
		APIKey:   apiKey,
		Model:    model,
		UseProxy: cfg.UseProxy,
		FromEnv:  fromEnv,
	}
}

func ToPublic(rc ResolvedConfig) PublicConfig {
	return PublicConfig{
		Provider:     rc.Provider,
		BaseURL:      rc.BaseURL,
		Model:        rc.Model,
		UseProxy:     rc.UseProxy,
		HasAPIKey:    rc.APIKey != "",
		APIKeyMasked: MaskKey(rc.APIKey),
		Configured:   rc.APIKey != "" && rc.BaseURL != "" && rc.Model != "",
		FromEnv:      rc.FromEnv,
	}
}

type apiStatusError struct {
	statusCode int
	message    string
}

func (e *apiStatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.statusCode, e.message)
}

func openaiEndpoint(baseURL string) string {
	b := trailingRe.ReplaceAllString(strings.TrimSpace(baseURL), "")
	if strings.HasSuffix(b, "/chat/completions") {
		return b
	}
	return b + "/chat/completions"
}

func anthropicEndpoint(baseURL string) string {
	b := trailingRe.ReplaceAllString(strings.TrimSpace(baseURL), "")
	if strings.HasSuffix(b, "/v1/messages") || strings.HasSuffix(b, "/messages") {
		return b
	}
	if strings.HasSuffix(b, "/v1") {
		return b + "/messages"
	}
	return b + "/v1/messages"
}

func extractAPIError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	var parsed struct {
		Error *struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
			msg = strings.TrimSpace(parsed.Error.Message)
		} else if strings.TrimSpace(parsed.Message) != "" {
			msg = strings.TrimSpace(parsed.Message)
		}
	}
	if len(msg) > 280 {
		msg = msg[:280] + "..."
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &apiStatusError{statusCode: status, message: msg}
}

func doChat(ctx context.Context, rc ResolvedConfig, mixedPort int, systemPrompt, userPrompt string, maxTokens int, timeout time.Duration) (string, error) {
	if strings.TrimSpace(rc.BaseURL) == "" {
		return "", fmt.Errorf("请先填写 API Base URL")
	}
	if strings.TrimSpace(rc.Model) == "" {
		return "", fmt.Errorf("请先填写模型名称")
	}
	if strings.TrimSpace(rc.APIKey) == "" {
		return "", fmt.Errorf("请先填写 API Key")
	}

	provider := NormalizeProvider(rc.Provider)
	var targetURL string
	var payloadBytes []byte
	var err error

	if provider == "anthropic" {
		targetURL = anthropicEndpoint(rc.BaseURL)
		mt := maxTokens
		if mt <= 0 {
			mt = 4096
		}
		payload := map[string]any{
			"model":       rc.Model,
			"max_tokens":  mt,
			"temperature": 0.2,
			"system":      systemPrompt,
			"messages": []map[string]string{
				{"role": "user", "content": userPrompt},
			},
		}
		payloadBytes, err = json.Marshal(payload)
	} else {
		targetURL = openaiEndpoint(rc.BaseURL)
		payload := map[string]any{
			"model":       rc.Model,
			"temperature": 0.2,
			"messages": []map[string]string{
				{"role": "system", "content": systemPrompt},
				{"role": "user", "content": userPrompt},
			},
		}
		if maxTokens > 0 {
			payload["max_tokens"] = maxTokens
		}
		payloadBytes, err = json.Marshal(payload)
	}
	if err != nil {
		return "", err
	}

	tryModes := []bool{false}
	if rc.UseProxy && mixedPort > 0 {
		tryModes = []bool{true, false}
	}

	var lastErr error
	for _, useProxy := range tryModes {
		tr := &http.Transport{Proxy: nil}
		if useProxy {
			if pu, parseErr := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort)); parseErr == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}

		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(payloadBytes))
		if reqErr != nil {
			cancel()
			return "", reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		if provider == "anthropic" {
			req.Header.Set("x-api-key", rc.APIKey)
			req.Header.Set("anthropic-version", "2023-06-01")
		} else {
			req.Header.Set("Authorization", "Bearer "+rc.APIKey)
		}

		client := &http.Client{Timeout: timeout, Transport: tr}
		resp, doErr := client.Do(req)
		if doErr != nil {
			cancel()
			lastErr = doErr
			continue
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			// Do not fall back to direct/proxy on explicit API HTTP errors (4xx/5xx).
			return "", extractAPIError(resp.StatusCode, raw)
		}

		content, parseErr := parseChatResponse(provider, raw)
		if parseErr != nil {
			return "", parseErr
		}
		return content, nil
	}

	if lastErr == nil {
		lastErr = errors.New("AI 请求失败")
	}
	return "", lastErr
}

func parseChatResponse(provider string, raw []byte) (string, error) {
	if provider == "anthropic" {
		var parsed struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return "", fmt.Errorf("解析 Anthropic 响应失败: %w", err)
		}
		var sb strings.Builder
		for _, c := range parsed.Content {
			if c.Text != "" {
				sb.WriteString(c.Text)
			}
		}
		txt := strings.TrimSpace(sb.String())
		if txt == "" {
			return "", fmt.Errorf("模型未返回有效文本内容")
		}
		return txt, nil
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("解析模型响应失败: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("模型响应 choices 为空")
	}
	var asStr string
	if json.Unmarshal(parsed.Choices[0].Message.Content, &asStr) == nil && strings.TrimSpace(asStr) != "" {
		return strings.TrimSpace(asStr), nil
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(parsed.Choices[0].Message.Content, &parts) == nil {
		var sb strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				sb.WriteString(p.Text)
			}
		}
		if txt := strings.TrimSpace(sb.String()); txt != "" {
			return txt, nil
		}
	}
	return "", fmt.Errorf("模型未返回有效的 message.content")
}

// TestConnection verifies model API reachability and credentials with a minimal prompt.
func TestConnection(ctx context.Context, rc ResolvedConfig, mixedPort int) (int64, string, error) {
	start := time.Now()
	reply, err := doChat(
		ctx,
		rc,
		mixedPort,
		"You are a health check endpoint. Reply with OK.",
		"Reply with OK only.",
		16,
		15*time.Second,
	)
	latencyMs := time.Since(start).Milliseconds()
	if latencyMs < 1 {
		latencyMs = 1
	}
	return latencyMs, strings.TrimSpace(reply), err
}

// BuildContextSummary creates a compact, secret-free overview of router policy groups and nodes.
func BuildContextSummary(st *config.PanelState) string {
	if st == nil {
		return "{}"
	}
	var subNames []string
	for _, s := range st.Subscriptions {
		if s.Enabled && strings.TrimSpace(s.Name) != "" {
			subNames = append(subNames, s.Name)
		}
	}
	var customNames []string
	for _, n := range st.CustomNodes {
		if n.Enabled && strings.TrimSpace(n.Name) != "" {
			customNames = append(customNames, n.Name)
		}
	}
	var regionNames []string
	for _, r := range st.RegionGroups {
		if r.Enabled && strings.TrimSpace(r.ID) != "" {
			regionNames = append(regionNames, r.ID)
		}
	}
	var groupNames []string
	for _, m := range st.RuleModules {
		if m.Enabled && strings.TrimSpace(m.GroupName) != "" {
			groupNames = append(groupNames, m.GroupName)
		}
	}
	var hostDomains []string
	for _, h := range st.Hosts {
		if h.Enabled && strings.TrimSpace(h.Domain) != "" {
			hostDomains = append(hostDomains, h.Domain)
		}
	}
	summary := map[string]any{
		"subscriptions":    subNames,
		"customNodeGroup":  st.CustomNodeGroup.Name,
		"customNodes":      customNames,
		"regionGroups":     regionNames,
		"ruleModuleGroups": groupNames,
		"finalPolicy":      st.FinalPolicy,
		"existingHosts":    hostDomains,
	}
	b, _ := json.MarshalIndent(summary, "", "  ")
	return string(b)
}

// ExtractScriptOutput parses JSON or fenced code block output from an LLM response.
func ExtractScriptOutput(raw string) (code string, summary string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}

	var parsed struct {
		Summary string `json:"summary"`
		Code    string `json:"code"`
	}
	tryJSON := func(candidate string) bool {
		if json.Unmarshal([]byte(candidate), &parsed) == nil && strings.TrimSpace(parsed.Code) != "" {
			code = strings.TrimSpace(parsed.Code)
			summary = strings.TrimSpace(parsed.Summary)
			return true
		}
		return false
	}

	if tryJSON(trimmed) {
		return code, summary
	}

	if idx := strings.Index(trimmed, "{"); idx >= 0 {
		if end := strings.LastIndex(trimmed, "}"); end > idx {
			if tryJSON(trimmed[idx : end+1]) {
				return code, summary
			}
		}
	}

	if matches := codeFenceRe.FindAllStringSubmatch(trimmed, -1); len(matches) > 0 {
		for _, m := range matches {
			inner := strings.TrimSpace(m[1])
			if strings.HasPrefix(inner, "{") && tryJSON(inner) {
				return code, summary
			}
			if strings.Contains(inner, "main") {
				code = inner
				loc := codeFenceRe.FindStringIndex(trimmed)
				if loc != nil && loc[0] > 0 {
					summary = strings.TrimSpace(trimmed[:loc[0]])
				}
				return code, summary
			}
		}
	}

	if strings.Contains(trimmed, "function main") || strings.Contains(trimmed, "const main") {
		return trimmed, ""
	}
	return "", ""
}

const scriptSystemPrompt = `你是 mihomo-gw（Clash/Mihomo + FlClash 风格）override.js 覆写脚本工程师。
你的任务是根据用户需求和当前脚本，输出修改后的完整 override.js 代码。

必须严格遵守以下规则：
1. 脚本由 Go goja JS 引擎执行：必须定义 function main(config) 并返回 config 对象；可使用 ES5/ES6 语法，禁止使用 fetch/require/import/process 等 Node 或浏览器 API，也不要用可选链 (?.) 或空值合并 (??) 以确保兼容性。
2. 保留原有脚本中与当前需求无关的规则、hosts、注释和策略组过滤逻辑，只做精准增量修改或按需调整。
3. 可安全修改的常见字段：
   - config.rules (数组，置顶用 unshift，勿覆盖既有数组元素)
   - config.hosts (对象，如 config.hosts["example.lan"] = "10.1.1.10")
   - config["proxy-providers"] (对象，可设置 exclude-filter / filter)
   - config["proxy-groups"] (数组，包含 Proxies、Direct、自建节点、各地区组与规则模块组)
   - config.dns / config.sniffer
4. 输出格式要求：只输出严格合法的 JSON 对象（不要任何 Markdown 代码块或额外解释文字）：
{"summary":"一句话中文说明本次改了什么","code":"修改后的完整 override.js 代码"}`

// GenerateScript calls the configured LLM to edit override.js, validates it via goja, and auto-repairs once on failure.
func GenerateScript(ctx context.Context, rc ResolvedConfig, mixedPort int, req ScriptEditRequest) (ScriptEditResult, error) {
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		return ScriptEditResult{}, fmt.Errorf("请输入你希望 AI 修改或新增的需求")
	}

	start := time.Now()
	st := req.State
	if st == nil {
		st = config.DefaultState()
	}
	currentCode := strings.TrimSpace(req.CurrentCode)
	if currentCode == "" {
		currentCode = config.ActiveScriptCode(st)
	}

	ctxSummary := BuildContextSummary(st)
	userPrompt := fmt.Sprintf(
		"当前路由上下文（仅名称与结构，无敏感信息）：\n%s\n\n当前 override.js 脚本内容：\n```javascript\n%s\n```\n\n用户需求：\n%s",
		ctxSummary,
		currentCode,
		prompt,
	)

	rawReply, err := doChat(ctx, rc, mixedPort, scriptSystemPrompt, userPrompt, 4096, 60*time.Second)
	if err != nil {
		return ScriptEditResult{}, err
	}

	code, summary := ExtractScriptOutput(rawReply)
	if code == "" {
		return ScriptEditResult{}, fmt.Errorf("模型未返回有效的 override.js 脚本代码")
	}
	if summary == "" {
		summary = "已根据需求更新 override.js 脚本"
	}

	baseCfg := config.BuildConfigMap(st)
	dry := config.RunOverrideScript(baseCfg, code, true)
	repaired := false

	if !dry.Ok {
		repairPrompt := fmt.Sprintf(
			"你刚才生成的 override.js 在 goja 沙箱预检时失败。\n错误信息：%s\n\n失败代码：\n```javascript\n%s\n```\n\n请修复该错误，并按要求只输出严格 JSON {\"summary\":\"...\",\"code\":\"...\"}。",
			dry.Error,
			code,
		)
		if rawRepair, repErr := doChat(ctx, rc, mixedPort, scriptSystemPrompt, repairPrompt, 4096, 45*time.Second); repErr == nil {
			if fixedCode, fixedSummary := ExtractScriptOutput(rawRepair); fixedCode != "" {
				dry2 := config.RunOverrideScript(baseCfg, fixedCode, true)
				if dry2.Ok {
					code = fixedCode
					if fixedSummary != "" {
						summary = fixedSummary
					}
					dry = dry2
					repaired = true
				} else {
					code = fixedCode
					dry = dry2
				}
			}
		}
	}

	return ScriptEditResult{
		Ok:         dry.Ok,
		Code:       code,
		Summary:    summary,
		DryRun:     dry,
		Repaired:   repaired,
		DurationMs: float64(time.Since(start).Milliseconds()),
		Model:      rc.Model,
		Provider:   rc.Provider,
	}, nil
}
