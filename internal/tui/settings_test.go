package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YourDoritos/pvpn/internal/config"
	tea "github.com/charmbracelet/bubbletea"
)

// Regression test for C-3: a failed cfg.Save() must keep m.saveErr populated
// and render the error in ViewWithConfig rather than silently clearing it.
func TestSettings_SaveErrorIsPreservedAndDisplayed(t *testing.T) {
	dir := t.TempDir()
	missingCfgDir := filepath.Join(dir, "does-not-exist")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(config.SetDirsForTest(missingCfgDir, dataDir))

	cfg := config.DefaultConfig()
	m := NewSettingsModel()
	m.SetSize(100, 40)

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}}, cfg, nil)
	if updated.saveErr == nil {
		t.Fatal("C-3 regression: saveErr cleared/nil after cfg.Save() failure")
	}
	if updated.saved {
		t.Fatal("saved should be false when cfg.Save() fails")
	}
	view := updated.ViewWithConfig(cfg)
	if !strings.Contains(view, "Could not save:") {
		t.Fatalf("ViewWithConfig did not render save error:\n%s", view)
	}
}
