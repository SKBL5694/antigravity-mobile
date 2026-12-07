package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	dangerGateHookKey           = "mgy-danger-command-gate"
	dangerGateMaxPrefsFileBytes = 512 * 1024
	dangerGateMaxScopePaths     = 200

	DangerCatFSDestructive   = "fs_destructive"
	DangerCatGitForce        = "git_force"
	DangerCatSQLDestructive  = "sql_destructive"
	DangerCatRemotePipeShell = "remote_pipe_shell"
	DangerCatSystemDisk      = "system_disk"
)

var allDangerGateCategories = []string{
	DangerCatFSDestructive,
	DangerCatGitForce,
	DangerCatSQLDestructive,
	DangerCatRemotePipeShell,
	DangerCatSystemDisk,
}

type dangerCommandRule struct {
	Category string
	Label    string
	Pattern  *regexp.Regexp
}

var dangerCommandRules = []dangerCommandRule{
	// 1. Destructive filesystem operations
	{
		Category: DangerCatFSDestructive,
		Label:    "recursive forced rm",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?rm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force|--force\s+--recursive)(?:\s|$)`),
	},
	{
		Category: DangerCatFSDestructive,
		Label:    "find -delete on root or home",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?find\s+(?:/|~|\$HOME)(?:\s|$).*?-delete(?:\s|$)`),
	},
	{
		Category: DangerCatFSDestructive,
		Label:    "PowerShell recursive force remove",
		Pattern:  regexp.MustCompile(`(?i)\bRemove-Item\b(?:[^;&|\n]*-(?:Recurse|r)\b[^;&|\n]*-(?:Force|fo)\b|[^;&|\n]*-(?:Force|fo)\b[^;&|\n]*-(?:Recurse|r)\b)`),
	},
	{
		Category: DangerCatFSDestructive,
		Label:    "Windows recursive directory remove",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:rd|rmdir)\s+(?:/s\s+/q|/q\s+/s)(?:\s|$)`),
	},
	// 2. Destructive / history-rewriting git operations
	{
		Category: DangerCatGitForce,
		Label:    "git force push",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])git\s+(?:-[^\s]+\s+)*push\b.*?(?:\s--force(?:-with-lease)?(?:\s|$)|\s-f(?:\s|$)|\s\+[A-Za-z0-9._/-]+)`),
	},
	{
		Category: DangerCatGitForce,
		Label:    "git reset --hard",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])git\s+(?:-[^\s]+\s+)*reset\b.*?\s--hard(?:\s|$)`),
	},
	{
		Category: DangerCatGitForce,
		Label:    "git clean -f",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])git\s+(?:-[^\s]+\s+)*clean\b.*?\s-[a-z]*f`),
	},
	{
		Category: DangerCatGitForce,
		Label:    "git branch -D",
		Pattern:  regexp.MustCompile(`(?:^|[;&|(\s])git\s+(?:-[^\s]+\s+)*branch\b.*?\s-D(?:\s|$)`),
	},
	{
		Category: DangerCatGitForce,
		Label:    "git checkout -- .",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])git\s+(?:-[^\s]+\s+)*checkout\s+--\s+\.(?:\s|$|[;&|])`),
	},
	// 3. Destructive SQL operations
	{
		Category: DangerCatSQLDestructive,
		Label:    "SQL DROP DATABASE/SCHEMA/TABLE",
		Pattern:  regexp.MustCompile(`(?i)\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b`),
	},
	{
		Category: DangerCatSQLDestructive,
		Label:    "SQL TRUNCATE TABLE",
		Pattern:  regexp.MustCompile(`(?i)\bTRUNCATE\s+TABLE\b`),
	},
	{
		Category: DangerCatSQLDestructive,
		Label:    "SQL unfiltered DELETE FROM",
		Pattern:  regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+[` + "`" + `"'\w.]+\s*(?:;|$)`),
	},
	// 4. Remote script piped straight into shell/interpreter
	{
		Category: DangerCatRemotePipeShell,
		Label:    "curl/wget piped to shell",
		Pattern:  regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi|pw)?sh\b`),
	},
	{
		Category: DangerCatRemotePipeShell,
		Label:    "curl/wget piped to python/perl/ruby/node",
		Pattern:  regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b`),
	},
	{
		Category: DangerCatRemotePipeShell,
		Label:    "PowerShell download piped to Invoke-Expression",
		Pattern:  regexp.MustCompile(`(?i)\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|;\n]*\|\s*(?:iex|Invoke-Expression)\b`),
	},
	// 5. System / disk / root-permission hazards
	{
		Category: DangerCatSystemDisk,
		Label:    "filesystem format (mkfs)",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?mkfs(?:\.[a-z0-9]+)?(?:\s|$)`),
	},
	{
		Category: DangerCatSystemDisk,
		Label:    "raw disk write (dd to /dev/)",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?dd\b.*?\bof=/dev/`),
	},
	{
		Category: DangerCatSystemDisk,
		Label:    "macOS diskutil erase",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?diskutil\s+erase(?:Disk|Volume|APFS)\b`),
	},
	{
		Category: DangerCatSystemDisk,
		Label:    "recursive chmod 777 on root/system path",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?chmod\s+-R\s+777\s+/(?:\s|$|etc|usr|var|bin|lib|System)`),
	},
	{
		Category: DangerCatSystemDisk,
		Label:    "host shutdown/reboot/halt",
		Pattern:  regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:sudo\s+)?(?:shutdown|reboot|halt|poweroff)(?:\s|$)`),
	},
}

func formatDangerGateHookCommand(execPath string) string {
	clean := strings.ReplaceAll(execPath, `"`, `\"`)
	return fmt.Sprintf(`"%s" danger-gate-hook`, clean)
}

func normalizeDangerGateScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "include":
		return "include"
	case "exclude":
		return "exclude"
	default:
		return ""
	}
}

func sanitizeDangerGateCategories(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(allDangerGateCategories))
	for _, c := range allDangerGateCategories {
		allowed[c] = struct{}{}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(allDangerGateCategories))
	for _, item := range raw {
		c := strings.ToLower(strings.TrimSpace(item))
		if _, ok := allowed[c]; !ok {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeDangerGatePaths(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, min(len(raw), dangerGateMaxScopePaths))
	for _, entry := range raw {
		p := strings.TrimSpace(entry)
		if !isSafeAbsoluteHookPath(p) {
			continue
		}
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, clean)
		if len(out) >= dangerGateMaxScopePaths {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IsDangerGateHookInstalled reports whether ~/.gemini/config/hooks.json currently
// has the mgy-danger-command-gate PreToolUse hook enabled.
func IsDangerGateHookInstalled() bool {
	p, err := hooksConfigPath()
	if err != nil || isSymlinkPath(p) {
		return false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil {
		return false
	}
	entryRaw, ok := root[dangerGateHookKey]
	if !ok || len(entryRaw) == 0 {
		return false
	}
	var entry struct {
		Enabled    *bool `json:"enabled"`
		PreToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
	}
	if json.Unmarshal(entryRaw, &entry) != nil {
		return false
	}
	if entry.Enabled != nil && !*entry.Enabled {
		return false
	}
	for _, g := range entry.PreToolUse {
		for _, h := range g.Hooks {
			if strings.Contains(h.Command, "danger-gate-hook") {
				return true
			}
		}
	}
	return false
}

// SyncDangerGateHook registers or removes the managed mgy-danger-command-gate
// PreToolUse entry in ~/.gemini/config/hooks.json while preserving all user-defined hooks.
func SyncDangerGateHook(enabled bool) error {
	p, err := hooksConfigPath()
	if err != nil {
		return err
	}
	if isSymlinkPath(p) {
		return errors.New("refusing to modify symlinked hooks.json")
	}

	root := make(map[string]any)
	raw, readErr := os.ReadFile(p)
	if readErr == nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("failed to parse existing hooks.json: %w", err)
		}
	} else if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}

	if enabled {
		execPath, err := resolveSelfExecutablePath()
		if err != nil || strings.TrimSpace(execPath) == "" {
			return fmt.Errorf("cannot locate mgy binary path: %w", err)
		}
		root[dangerGateHookKey] = map[string]any{
			"enabled": true,
			"PreToolUse": []map[string]any{
				{
					"matcher": "run_command",
					"hooks": []map[string]any{
						{
							"type":    "command",
							"command": formatDangerGateHookCommand(execPath),
							"timeout": 5,
						},
					},
				},
			},
		}
	} else {
		if _, exists := root[dangerGateHookKey]; !exists && os.IsNotExist(readErr) {
			return nil
		}
		delete(root, dangerGateHookKey)
	}

	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	tmp := p + ".mgy.tmp"
	if err := os.WriteFile(tmp, encoded, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type dangerGateHookInput struct {
	ConversationID string   `json:"conversationId"`
	WorkspacePaths []string `json:"workspacePaths"`
	Cwd            string   `json:"cwd"`
	ToolCall       struct {
		ID   string         `json:"id"`
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

type dangerGateHookOutput struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type dangerGateDiskConfig struct {
	Categories []string
	Scope      string
	Paths      []string
}

func loadDangerGateConfig() dangerGateDiskConfig {
	prefsPath := aiAssistPrefsFilePath()
	if prefsPath == "" || isSymlinkPath(prefsPath) {
		return dangerGateDiskConfig{}
	}
	f, err := openRegularNoFollow(prefsPath)
	if err != nil {
		return dangerGateDiskConfig{}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > dangerGateMaxPrefsFileBytes {
		return dangerGateDiskConfig{}
	}
	raw, err := io.ReadAll(io.LimitReader(f, dangerGateMaxPrefsFileBytes))
	if err != nil {
		return dangerGateDiskConfig{}
	}
	var cfg struct {
		Categories []string `json:"dangerGateCategories"`
		Scope      string   `json:"dangerGateScope"`
		Paths      []string `json:"dangerGatePaths"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return dangerGateDiskConfig{}
	}
	return dangerGateDiskConfig{
		Categories: sanitizeDangerGateCategories(cfg.Categories),
		Scope:      normalizeDangerGateScope(cfg.Scope),
		Paths:      sanitizeDangerGatePaths(cfg.Paths),
	}
}

func resolveDangerGatePath(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	if realPath, err := filepath.EvalSymlinks(clean); err == nil && realPath != "" {
		return filepath.Clean(realPath)
	}
	return clean
}

func resolveDangerGateWorktreeMain(dir string) string {
	cur := resolveDangerGatePath(dir)
	for depth := 0; depth < 12 && cur != ""; depth++ {
		dotGit := filepath.Join(cur, ".git")
		fi, err := os.Lstat(dotGit)
		if err == nil {
			if fi.IsDir() || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 4096 {
				return ""
			}
			raw, rErr := os.ReadFile(dotGit)
			if rErr != nil {
				return ""
			}
			line := strings.TrimSpace(string(raw))
			if !strings.HasPrefix(strings.ToLower(line), "gitdir:") {
				return ""
			}
			gitDir := strings.TrimSpace(line[len("gitdir:"):])
			if gitDir == "" || strings.ContainsRune(gitDir, 0) {
				return ""
			}
			if !filepath.IsAbs(gitDir) {
				gitDir = filepath.Join(cur, gitDir)
			}
			slash := filepath.ToSlash(resolveDangerGatePath(gitDir))
			idx := strings.LastIndex(strings.ToLower(slash), "/.git/worktrees/")
			if idx <= 0 {
				return ""
			}
			mainRoot := filepath.FromSlash(slash[:idx])
			if isSafeAbsoluteHookPath(mainRoot) {
				return resolveDangerGatePath(mainRoot)
			}
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func matchesDangerGateScope(scope string, roots, workspacePaths []string, cwd string) bool {
	norm := normalizeDangerGateScope(scope)
	if norm == "" {
		return true
	}
	candidates := make([]string, 0, len(workspacePaths)*2+2)
	add := func(raw string) {
		p := strings.TrimSpace(raw)
		if !isSafeAbsoluteHookPath(p) {
			return
		}
		res := resolveDangerGatePath(p)
		candidates = append(candidates, res)
		if mainRoot := resolveDangerGateWorktreeMain(res); mainRoot != "" && mainRoot != res {
			candidates = append(candidates, mainRoot)
		}
	}
	for _, ws := range workspacePaths {
		add(ws)
	}
	if strings.TrimSpace(cwd) != "" {
		add(cwd)
	}
	matched := false
	for _, cand := range candidates {
		c := resolveDangerGatePath(cand)
		for _, root := range roots {
			r := resolveDangerGatePath(root)
			cc, rr := c, r
			if runtime.GOOS == "windows" {
				cc = strings.ToLower(cc)
				rr = strings.ToLower(rr)
			}
			rel, err := filepath.Rel(rr, cc)
			if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
				matched = true
				break
			}
		}
		if matched {
			break
		}
	}
	if norm == "include" {
		return matched
	}
	return !matched
}

// evaluateDangerCommand checks cmdLine against enabled danger categories and returns the first match.
// If activeCategories is empty, all built-in categories are evaluated.
func evaluateDangerCommand(cmdLine string, activeCategories []string) (category, label string, matched bool) {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return "", "", false
	}
	var allowed map[string]struct{}
	if len(activeCategories) > 0 {
		allowed = make(map[string]struct{}, len(activeCategories))
		for _, c := range activeCategories {
			allowed[c] = struct{}{}
		}
	}
	for _, rule := range dangerCommandRules {
		if allowed != nil {
			if _, ok := allowed[rule.Category]; !ok {
				continue
			}
		}
		if rule.Pattern.MatchString(trimmed) {
			return rule.Category, rule.Label, true
		}
	}
	return "", "", false
}

func extractCommandLineFromToolArgs(args map[string]any) string {
	for _, key := range []string{"CommandLine", "commandLine", "command", "Command", "cmd"} {
		if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// RunDangerGateHook executes the Antigravity PreToolUse hook protocol on stdin/stdout.
// It NEVER returns "allow": matching high-risk commands emit `{"decision":"force_ask","reason":...}`
// (bypassing cached "Always Allow" approvals), while non-matching commands and safe fallbacks
// emit `{}` so native Antigravity permission controls stay untouched.
func RunDangerGateHook(r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(r, 512*1024))
	if err != nil {
		return writeEmptyHookOutput(w)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return writeEmptyHookOutput(w)
	}
	var input dangerGateHookInput
	if json.Unmarshal(raw, &input) != nil {
		return writeEmptyHookOutput(w)
	}
	toolName := strings.ToLower(strings.TrimSpace(input.ToolCall.Name))
	if toolName != "" && toolName != "run_command" {
		return writeEmptyHookOutput(w)
	}
	cmdLine := extractCommandLineFromToolArgs(input.ToolCall.Args)
	if cmdLine == "" {
		return writeEmptyHookOutput(w)
	}

	cfg := loadDangerGateConfig()
	if !matchesDangerGateScope(cfg.Scope, cfg.Paths, input.WorkspacePaths, input.Cwd) {
		return writeEmptyHookOutput(w)
	}
	cat, label, hit := evaluateDangerCommand(cmdLine, cfg.Categories)
	if !hit {
		return writeEmptyHookOutput(w)
	}

	out := dangerGateHookOutput{
		Decision: "force_ask",
		Reason:   fmt.Sprintf("[Multigravity Safety Gate] High-risk command detected (%s: %s). Explicit confirmation required.", cat, label),
	}
	enc, err := json.Marshal(out)
	if err != nil {
		return writeEmptyHookOutput(w)
	}
	_, err = w.Write(append(enc, '\n'))
	return err
}
