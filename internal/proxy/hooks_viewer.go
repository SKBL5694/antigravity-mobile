package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const hooksViewerMaxFileBytes = 512 * 1024

var workspaceHooksSubdirs = []string{".agents", ".agent", "_agents", "_agent"}

var flatHookEvents = []string{"SessionStart", "PreInvocation", "PostInvocation", "Stop"}
var groupedHookEvents = []string{"PreToolUse", "PostToolUse"}

// HookHandlerSummary is a sanitized, read-only summary of a single command handler inside hooks.json.
type HookHandlerSummary struct {
	Event          string `json:"event"`
	Matcher        string `json:"matcher,omitempty"`
	Type           string `json:"type"`
	CommandPreview string `json:"commandPreview"`
	TimeoutSec     int    `json:"timeoutSec,omitempty"`
}

// HookEntrySummary summarizes one named lifecycle hook in global or workspace hooks.json.
type HookEntrySummary struct {
	Name      string               `json:"name"`
	Scope     string               `json:"scope"`               // "global" or "workspace"
	SourceDir string               `json:"sourceDir,omitempty"` // e.g. ".agents" for workspace hooks
	FilePath  string               `json:"filePath"`
	Enabled   bool                 `json:"enabled"`
	Managed   bool                 `json:"managed,omitempty"`
	Events    []string             `json:"events"`
	Handlers  []HookHandlerSummary `json:"handlers"`
}

// HooksListResponse is returned by GET /gateway/hooks and POST /gateway/hooks/toggle.
type HooksListResponse struct {
	GlobalPath    string             `json:"globalPath"`
	WorkspacePath string             `json:"workspacePath,omitempty"`
	Hooks         []HookEntrySummary `json:"hooks"`
}

type hookToggleRequest struct {
	Scope         string `json:"scope"`
	WorkspacePath string `json:"workspacePath,omitempty"`
	SourceDir     string `json:"sourceDir,omitempty"`
	Name          string `json:"name"`
	Enabled       *bool  `json:"enabled"`
}

func isAllowedWorkspaceHookSubdir(dir string) bool {
	for _, candidate := range workspaceHooksSubdirs {
		if dir == candidate {
			return true
		}
	}
	return false
}

func readHooksJSONFile(path string) (map[string]json.RawMessage, error) {
	if path == "" || isSymlinkPath(path) {
		return nil, os.ErrNotExist
	}
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("hooks.json is not a regular file")
	}
	if fi.Size() == 0 {
		return map[string]json.RawMessage{}, nil
	}
	if fi.Size() > hooksViewerMaxFileBytes {
		return nil, errors.New("hooks.json exceeds size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, hooksViewerMaxFileBytes))
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	return root, nil
}

type rawHookHandler struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

type rawHookMatcherGroup struct {
	Matcher string           `json:"matcher"`
	Hooks   []rawHookHandler `json:"hooks"`
}

func sanitizeHookCommandPreview(cmd string) string {
	cleaned := strings.TrimSpace(redactRehydrateText(cmd))
	cleaned = strings.ReplaceAll(cleaned, "\r", " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	return truncateRunesTail(cleaned, 240)
}

func parseHooksFromFile(filePath, scope, sourceDir string) []HookEntrySummary {
	root, err := readHooksJSONFile(filePath)
	if err != nil || len(root) == 0 {
		return nil
	}
	names := make([]string, 0, len(root))
	for k := range root {
		names = append(names, k)
	}
	sort.Strings(names)

	out := make([]HookEntrySummary, 0, len(names))
	for _, name := range names {
		var obj map[string]json.RawMessage
		if json.Unmarshal(root[name], &obj) != nil || obj == nil {
			continue
		}
		enabled := true
		if rawEnabled, ok := obj["enabled"]; ok {
			var b bool
			if json.Unmarshal(rawEnabled, &b) == nil {
				enabled = b
			}
		}

		events := make([]string, 0, 4)
		handlers := make([]HookHandlerSummary, 0, 4)
		for _, ev := range flatHookEvents {
			rawEv, ok := obj[ev]
			if !ok {
				continue
			}
			var list []rawHookHandler
			if json.Unmarshal(rawEv, &list) != nil || len(list) == 0 {
				continue
			}
			events = append(events, ev)
			for _, h := range list {
				ht := strings.TrimSpace(h.Type)
				if ht == "" {
					ht = "command"
				}
				handlers = append(handlers, HookHandlerSummary{
					Event:          ev,
					Type:           ht,
					CommandPreview: sanitizeHookCommandPreview(h.Command),
					TimeoutSec:     h.Timeout,
				})
			}
		}
		for _, ev := range groupedHookEvents {
			rawEv, ok := obj[ev]
			if !ok {
				continue
			}
			var groups []rawHookMatcherGroup
			if json.Unmarshal(rawEv, &groups) != nil || len(groups) == 0 {
				continue
			}
			addedEvent := false
			for _, g := range groups {
				for _, h := range g.Hooks {
					if !addedEvent {
						events = append(events, ev)
						addedEvent = true
					}
					ht := strings.TrimSpace(h.Type)
					if ht == "" {
						ht = "command"
					}
					handlers = append(handlers, HookHandlerSummary{
						Event:          ev,
						Matcher:        strings.TrimSpace(g.Matcher),
						Type:           ht,
						CommandPreview: sanitizeHookCommandPreview(h.Command),
						TimeoutSec:     h.Timeout,
					})
				}
			}
		}

		out = append(out, HookEntrySummary{
			Name:      name,
			Scope:     scope,
			SourceDir: sourceDir,
			FilePath:  filePath,
			Enabled:   enabled,
			Managed:   strings.HasPrefix(name, "mgy-"),
			Events:    events,
			Handlers:  handlers,
		})
	}
	return out
}

func collectLifecycleHooks(workspacePath string) HooksListResponse {
	globalPath, _ := hooksConfigPath()
	resp := HooksListResponse{
		GlobalPath:    globalPath,
		WorkspacePath: workspacePath,
		Hooks:         []HookEntrySummary{},
	}
	if globalPath != "" {
		resp.Hooks = append(resp.Hooks, parseHooksFromFile(globalPath, "global", "")...)
	}
	if workspacePath != "" {
		for _, sub := range workspaceHooksSubdirs {
			subPath := filepath.Join(workspacePath, sub)
			if isSymlinkPath(subPath) {
				continue
			}
			candidate := filepath.Join(subPath, "hooks.json")
			resp.Hooks = append(resp.Hooks, parseHooksFromFile(candidate, "workspace", sub)...)
		}
	}
	return resp
}

// toggleExistingHookEnabled flips ONLY the boolean "enabled" field on an existing hook entry.
// It strictly refuses to create hooks or mutate any command/matcher fields to avoid introducing
// a remote command-execution surface over HTTP.
func toggleExistingHookEnabled(filePath, hookName string, enabled bool) error {
	hookName = strings.TrimSpace(hookName)
	if hookName == "" {
		return errors.New("hook name is required")
	}
	if filePath == "" || isSymlinkPath(filePath) {
		return errors.New("refusing to modify missing or symlinked hooks.json")
	}
	parentDir := filepath.Dir(filePath)
	if isSymlinkPath(parentDir) {
		return errors.New("refusing to modify hooks.json under symlinked directory")
	}
	root, err := readHooksJSONFile(filePath)
	if err != nil {
		return err
	}
	entryRaw, exists := root[hookName]
	if !exists {
		return os.ErrNotExist
	}
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(entryRaw, &entry); err != nil || entry == nil {
		return errors.New("target hook entry is not a JSON object")
	}
	enabledRaw, _ := json.Marshal(enabled)
	entry["enabled"] = enabledRaw
	updatedEntry, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	root[hookName] = updatedEntry

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	tmp := filePath + ".mgy.tmp"
	if err := os.WriteFile(tmp, encoded, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// HandleLifecycleHooks serves read-only inspection (`GET /gateway/hooks`) and boolean enable/disable
// toggling (`POST /gateway/hooks/toggle`) for Antigravity lifecycle hooks (`hooks.json`).
func (p *Proxy) HandleLifecycleHooks(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/gateway/hooks":
		if r.Method != http.MethodGet {
			writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		workspacePath := strings.TrimSpace(r.URL.Query().Get("workspacePath"))
		if workspacePath != "" {
			validWS, err := validateWorkspaceDir(workspacePath, false)
			if err != nil {
				writeJSONError(w, err.Error(), http.StatusForbidden)
				return
			}
			workspacePath = validWS
		}
		writeJSONOK(w, collectLifecycleHooks(workspacePath))

	case "/gateway/hooks/toggle":
		if r.Method != http.MethodPost {
			writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req hookToggleRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
		if err := dec.Decode(&req); err != nil {
			writeJSONError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if req.Enabled == nil || strings.TrimSpace(req.Name) == "" {
			writeJSONError(w, "name and enabled are required", http.StatusBadRequest)
			return
		}

		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		workspacePath := strings.TrimSpace(req.WorkspacePath)
		if workspacePath != "" {
			validWS, err := validateWorkspaceDir(workspacePath, false)
			if err != nil {
				writeJSONError(w, err.Error(), http.StatusForbidden)
				return
			}
			workspacePath = validWS
		}

		var targetFile string
		switch scope {
		case "global":
			gp, err := hooksConfigPath()
			if err != nil || gp == "" {
				writeJSONError(w, "cannot resolve global hooks.json", http.StatusInternalServerError)
				return
			}
			targetFile = gp
		case "workspace":
			if workspacePath == "" {
				writeJSONError(w, "workspacePath is required for workspace scope", http.StatusBadRequest)
				return
			}
			sub := strings.TrimSpace(req.SourceDir)
			if !isAllowedWorkspaceHookSubdir(sub) {
				writeJSONError(w, "invalid sourceDir", http.StatusBadRequest)
				return
			}
			targetFile = filepath.Join(workspacePath, sub, "hooks.json")
		default:
			writeJSONError(w, "scope must be global or workspace", http.StatusBadRequest)
			return
		}

		if err := toggleExistingHookEnabled(targetFile, req.Name, *req.Enabled); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeJSONError(w, "hook not found", http.StatusNotFound)
				return
			}
			writeJSONError(w, err.Error(), http.StatusForbidden)
			return
		}

		// Keep AI Assist preference mirrored when toggling the gateway-managed rehydration hook.
		if scope == "global" && strings.TrimSpace(req.Name) == rehydrateHookKey && p != nil {
			val := *req.Enabled
			_, _ = p.aiAssistPrefs.Update(AIAssistPrefsPatch{PostCompactRehydrateEnabled: &val})
		}

		writeJSONOK(w, collectLifecycleHooks(workspacePath))

	default:
		writeJSONError(w, "not found", http.StatusNotFound)
	}
}
