package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antigravity-mobile/internal/inspector"
)

func writeSampleRehydrateTranscript(t *testing.T, dir, codeFile string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	tp := filepath.Join(dir, "transcript.jsonl")
	rows := []map[string]any{
		{"step_index": 0, "type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "DONE", "created_at": "2026-12-07T01:00:00Z", "content": "Keep working on scoped project"},
		{
			"step_index": 1,
			"type":       "CORTEX_STEP_TYPE_PLANNER_RESPONSE",
			"status":     "DONE",
			"created_at": "2026-12-07T01:00:05Z",
			"content":    "Editing app.go",
			"tool_calls": []map[string]any{{"name": "edit_file", "args": map[string]any{"Path": codeFile}}},
		},
		{"step_index": 2, "type": "CORTEX_STEP_TYPE_CHECKPOINT", "status": "CORTEX_STEP_STATUS_DONE", "created_at": "2026-12-07T01:00:10Z", "content": "Compacted"},
	}
	var buf bytes.Buffer
	for _, r := range rows {
		b, _ := json.Marshal(r)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(tp, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return tp
}

func TestSanitizeRehydrateScopeAndPaths(t *testing.T) {
	if got := normalizeRehydrateScope("ALL"); got != "" {
		t.Fatalf("expected empty for ALL, got %q", got)
	}
	if got := normalizeRehydrateScope(" Include "); got != RehydrateScopeInclude {
		t.Fatalf("expected include, got %q", got)
	}
	if got := normalizeRehydrateScope("EXCLUDE"); got != RehydrateScopeExclude {
		t.Fatalf("expected exclude, got %q", got)
	}
	if got := normalizeRehydrateScope("bogus"); got != "" {
		t.Fatalf("expected empty fallback for unknown scope, got %q", got)
	}

	tmp := t.TempDir()
	a := filepath.Join(tmp, "alpha")
	b := filepath.Join(tmp, "beta")
	cleaned := sanitizeRehydrateProjectPaths([]string{
		a,
		a + string(filepath.Separator),
		"relative/path",
		tmp + "/../escape",
		"//unc/share",
		b,
		"",
	})
	if len(cleaned) != 2 || cleaned[0] != filepath.Clean(a) || cleaned[1] != filepath.Clean(b) {
		t.Fatalf("unexpected sanitized paths: %v", cleaned)
	}
}

func TestRehydrateHookProjectScopeIncludeExcludeAndWorktree(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prefsPath := filepath.Join(home, "ai_assist_prefs.json")
	t.Setenv("MGY_AI_ASSIST_PREFS_PATH", prefsPath)

	root := t.TempDir()
	projA := filepath.Join(root, "proj-a")
	projB := filepath.Join(root, "proj-b")
	subA := filepath.Join(projA, "pkg", "sub")
	worktreeA := filepath.Join(root, "proj-a_worktrees", "feat-x")
	for _, d := range []string{projA, projB, subA, worktreeA, filepath.Join(projA, ".git", "worktrees", "feat-x")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate linked git worktree pointer file.
	gitFile := filepath.Join(worktreeA, ".git")
	gitDirTarget := filepath.Join(projA, ".git", "worktrees", "feat-x")
	if err := os.WriteFile(gitFile, []byte("gitdir: "+gitDirTarget+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	codeA := filepath.Join(projA, "app.go")
	codeB := filepath.Join(projB, "app.go")
	codeWT := filepath.Join(worktreeA, "app.go")
	for _, f := range []string{codeA, codeB, codeWT} {
		if err := os.WriteFile(f, []byte("package app\nfunc Run() {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	writePrefs := func(scope string, paths []string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"postCompactRehydrateEnabled": true,
			"postCompactRehydrateScope":   scope,
			"postCompactRehydratePaths":   paths,
		})
		if err := os.WriteFile(prefsPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	runHook := func(name, ws, code string) string {
		t.Helper()
		tp := writeSampleRehydrateTranscript(t, filepath.Join(root, "conv-"+name), code)
		req, _ := json.Marshal(rehydrateHookInput{
			ConversationID:  name,
			WorkspacePaths:  []string{ws},
			TranscriptPath:  tp,
			InitialNumSteps: 4,
		})
		var out bytes.Buffer
		if err := RunRehydrateHook(bytes.NewReader(req), &out); err != nil {
			t.Fatalf("RunRehydrateHook(%s) failed: %v", name, err)
		}
		return strings.TrimSpace(out.String())
	}

	// 1. Missing prefs file falls back to "all" (injects).
	if got := runHook("missing-prefs", projB, codeB); got == "{}" {
		t.Fatalf("expected injection when prefs file is missing")
	}

	// 2. Include mode with empty paths suppresses all projects.
	writePrefs("include", nil)
	if got := runHook("include-empty", projA, codeA); got != "{}" {
		t.Fatalf("expected {} for include mode with empty list, got %s", got)
	}

	// 3. Include mode with projA allows projA, subdir of projA, and linked git worktree of projA; skips projB.
	writePrefs("include", []string{projA})
	if got := runHook("include-a", projA, codeA); !strings.Contains(got, "Keep working on scoped project") {
		t.Fatalf("expected injection for included projA, got %s", got)
	}
	if got := runHook("include-sub-a", subA, codeA); !strings.Contains(got, "Keep working on scoped project") {
		t.Fatalf("expected injection for subdirectory of included projA, got %s", got)
	}
	if got := runHook("include-wt-a", worktreeA, codeWT); !strings.Contains(got, "Keep working on scoped project") {
		t.Fatalf("expected injection for linked git worktree of included projA, got %s", got)
	}
	if got := runHook("include-b", projB, codeB); got != "{}" {
		t.Fatalf("expected {} for non-included projB, got %s", got)
	}

	// 4. Exclude mode with projA skips projA & its linked worktree, allows projB.
	writePrefs("exclude", []string{projA})
	if got := runHook("exclude-a", projA, codeA); got != "{}" {
		t.Fatalf("expected {} for excluded projA, got %s", got)
	}
	if got := runHook("exclude-wt-a", worktreeA, codeWT); got != "{}" {
		t.Fatalf("expected {} for linked worktree of excluded projA, got %s", got)
	}
	if got := runHook("exclude-b", projB, codeB); !strings.Contains(got, "Keep working on scoped project") {
		t.Fatalf("expected injection for non-excluded projB, got %s", got)
	}

	// 5. Symlink alias resolves cleanly to canonical project root.
	linkA := filepath.Join(root, "link-to-a")
	if err := os.Symlink(projA, linkA); err == nil {
		writePrefs("include", []string{projA})
		if !matchesRehydrateProjectScope("include", []string{projA}, []string{linkA}, "") {
			t.Fatalf("expected symlink alias of projA to match include scope")
		}
	}
}

func TestHandleAIAssistPrefs_PersistsRehydrateScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MGY_AI_ASSIST_PREFS_PATH", filepath.Join(home, "ai_assist_prefs.json"))
	t.Setenv("MGY_HOOKS_CONFIG_PATH", filepath.Join(home, "hooks.json"))

	p := NewProxy(inspector.NewInspector(time.Second))
	ws := filepath.Join(home, "my-repo")
	body, _ := json.Marshal(map[string]any{
		"postCompactRehydrateScope": "include",
		"postCompactRehydratePaths": []string{ws, "relative/ignored"},
	})
	rec := httptest.NewRecorder()
	p.HandleAIAssistPrefs(rec, httptest.NewRequest(http.MethodPost, "/gateway/ai-assist/prefs", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp AIAssistStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Prefs.PostCompactRehydrateScope != "include" {
		t.Fatalf("expected scope=include, got %q", resp.Prefs.PostCompactRehydrateScope)
	}
	if len(resp.Prefs.PostCompactRehydratePaths) != 1 || resp.Prefs.PostCompactRehydratePaths[0] != ws {
		t.Fatalf("unexpected persisted paths: %v", resp.Prefs.PostCompactRehydratePaths)
	}

	// Reset back to "all" clears scope field cleanly.
	rec2 := httptest.NewRecorder()
	p.HandleAIAssistPrefs(rec2, httptest.NewRequest(http.MethodPost, "/gateway/ai-assist/prefs", strings.NewReader(`{"postCompactRehydrateScope":"all"}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on reset, got %d", rec2.Code)
	}
	var resp2 AIAssistStatusResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if resp2.Prefs.PostCompactRehydrateScope != "" {
		t.Fatalf("expected empty scope after reset to all, got %q", resp2.Prefs.PostCompactRehydrateScope)
	}
}
