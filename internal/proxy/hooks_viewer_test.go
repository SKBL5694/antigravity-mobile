package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antigravity-mobile/internal/inspector"
)

func TestHandleLifecycleHooks_ReadRedactionAndSafeToggle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	globalHooks := filepath.Join(home, ".gemini", "config", "hooks.json")
	t.Setenv("MGY_HOOKS_CONFIG_PATH", globalHooks)
	if err := os.MkdirAll(filepath.Dir(globalHooks), 0700); err != nil {
		t.Fatal(err)
	}

	globalDoc := `{
  "mgy-post-compact-rehydrate": {
    "enabled": true,
    "PreInvocation": [
      {"type": "command", "command": "\"/usr/local/bin/mgy\" rehydrate-hook", "timeout": 10}
    ]
  },
  "audit-cmd": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {"type": "command", "command": "./audit.sh --token Bearer secretToken1234567890", "timeout": 15}
        ]
      }
    ]
  }
}`
	if err := os.WriteFile(globalHooks, []byte(globalDoc), 0600); err != nil {
		t.Fatal(err)
	}

	wsDir := filepath.Join(home, "proj")
	t.Setenv("ALLOWED_WORKSPACE_ROOTS", wsDir)
	wsHooksDir := filepath.Join(wsDir, ".agents")
	if err := os.MkdirAll(wsHooksDir, 0700); err != nil {
		t.Fatal(err)
	}
	wsHooks := filepath.Join(wsHooksDir, "hooks.json")
	wsDoc := `{
  "repo-lint": {
    "enabled": false,
    "PostToolUse": [
      {
        "matcher": "edit_file|write_file",
        "hooks": [{"command": "npm run lint -- api_key=supersecret999999"}]
      }
    ],
    "Stop": [
      {"command": "./check-clean.sh"}
    ]
  }
}`
	if err := os.WriteFile(wsHooks, []byte(wsDoc), 0600); err != nil {
		t.Fatal(err)
	}

	p := NewProxy(inspector.NewInspector(time.Second))

	// 1. GET /gateway/hooks lists global + workspace hooks and redacts secrets in command previews.
	getURL := "/gateway/hooks?workspacePath=" + url.QueryEscape(wsDir)
	rec := httptest.NewRecorder()
	p.HandleLifecycleHooks(rec, httptest.NewRequest(http.MethodGet, getURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /gateway/hooks failed: %d %s", rec.Code, rec.Body.String())
	}
	rawBody := rec.Body.String()
	if strings.Contains(rawBody, "secretToken1234567890") || strings.Contains(rawBody, "supersecret999999") {
		t.Fatalf("secret leaked in command preview: %s", rawBody)
	}

	var listResp HooksListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Hooks) != 3 {
		t.Fatalf("expected 3 hooks (2 global + 1 workspace), got %d: %+v", len(listResp.Hooks), listResp.Hooks)
	}

	var foundAudit, foundRepo bool
	for _, h := range listResp.Hooks {
		if h.Name == "audit-cmd" {
			foundAudit = true
			if !h.Enabled || h.Scope != "global" || len(h.Handlers) != 1 || h.Handlers[0].Matcher != "run_command" {
				t.Fatalf("unexpected audit-cmd entry: %+v", h)
			}
		}
		if h.Name == "repo-lint" {
			foundRepo = true
			if h.Enabled || h.Scope != "workspace" || h.SourceDir != ".agents" || len(h.Handlers) != 2 {
				t.Fatalf("unexpected repo-lint entry: %+v", h)
			}
		}
	}
	if !foundAudit || !foundRepo {
		t.Fatalf("missing expected hooks in response: %+v", listResp.Hooks)
	}

	// 2. Toggle existing workspace hook preserves original command string verbatim on disk.
	toggleBody, _ := json.Marshal(map[string]any{
		"scope":         "workspace",
		"workspacePath": wsDir,
		"sourceDir":     ".agents",
		"name":          "repo-lint",
		"enabled":       true,
	})
	rec2 := httptest.NewRecorder()
	p.HandleLifecycleHooks(rec2, httptest.NewRequest(http.MethodPost, "/gateway/hooks/toggle", bytes.NewReader(toggleBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST toggle failed: %d %s", rec2.Code, rec2.Body.String())
	}
	diskAfter, _ := os.ReadFile(wsHooks)
	if !strings.Contains(string(diskAfter), "supersecret999999") {
		t.Fatalf("toggle must not corrupt original command string on disk: %s", string(diskAfter))
	}
	if !strings.Contains(string(diskAfter), `"enabled": true`) {
		t.Fatalf("expected enabled:true persisted: %s", string(diskAfter))
	}

	// 3. Refuses to create non-existent hook or accept path-traversal sourceDir.
	for _, bad := range []map[string]any{
		{"scope": "global", "name": "does-not-exist", "enabled": true},
		{"scope": "workspace", "workspacePath": wsDir, "sourceDir": "../escape", "name": "repo-lint", "enabled": false},
		{"scope": "workspace", "workspacePath": filepath.Join(home, "outside"), "sourceDir": ".agents", "name": "repo-lint", "enabled": false},
	} {
		b, _ := json.Marshal(bad)
		r := httptest.NewRecorder()
		p.HandleLifecycleHooks(r, httptest.NewRequest(http.MethodPost, "/gateway/hooks/toggle", bytes.NewReader(b)))
		if r.Code == http.StatusOK {
			t.Fatalf("expected error for invalid toggle payload %+v, got 200", bad)
		}
	}

	// 4. Rejects symlinked hooks.json.
	symTarget := filepath.Join(home, "real_hooks.json")
	_ = os.WriteFile(symTarget, []byte(`{"x":{"enabled":true}}`), 0600)
	symPath := filepath.Join(home, "symlink_hooks.json")
	if err := os.Symlink(symTarget, symPath); err == nil {
		if err := toggleExistingHookEnabled(symPath, "x", false); err == nil {
			t.Fatalf("expected symlinked hooks.json toggle to fail")
		}
	}
}
