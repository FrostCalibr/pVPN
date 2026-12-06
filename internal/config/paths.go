package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// SocketGroup is the Unix group that gates access to config, data,
// and the IPC socket. Both the daemon and unprivileged TUI users
// must share this group.
const SocketGroup = "pvpn"

// configDir and dataDir hold the resolved paths. They default to the
// system locations and can be overridden in tests via setTestDirs.
var (
	configDir = "/etc/pvpn"
	dataDir   = "/var/lib/pvpn"
)

// ConfigDir returns the configuration directory (/etc/pvpn).
func ConfigDir() string {
	return configDir
}

// DataDir returns the data directory (/var/lib/pvpn).
func DataDir() string {
	return dataDir
}

// SetDirsForTest overrides config and data directories for tests and returns
// a restore function.
func SetDirsForTest(cfgDir, datDir string) func() {
	oldCfg, oldDat := configDir, dataDir
	configDir = cfgDir
	dataDir = datDir
	return func() {
		configDir = oldCfg
		dataDir = oldDat
	}
}

// DebugPaths prints the resolved paths (for troubleshooting).
func DebugPaths() string {
	return fmt.Sprintf("config=%s data=%s session=%s", ConfigDir(), DataDir(), SessionFile())
}

// ConfigFile returns the path to the config file.
func ConfigFile() string {
	return filepath.Join(ConfigDir(), "config.toml")
}

// SessionFile returns the path to the encrypted session file.
func SessionFile() string {
	return filepath.Join(DataDir(), "session.enc")
}

// SessionKeyFile returns the path to the root-only session encryption key.
func SessionKeyFile() string {
	return filepath.Join(DataDir(), "session.key")
}

// LocalAgentCAFile returns the path to an optional rotated Local Agent CA bundle.
func LocalAgentCAFile() string {
	return filepath.Join(ConfigDir(), "local-agent-ca.pem")
}

// ServerCacheFile returns the path to the cached Proton server list.
// The list is ~18k entries and several MB; caching it means a daemon
// restart does not need to refetch the single most rate-limited call
// the client makes.
func ServerCacheFile() string {
	return filepath.Join(DataDir(), "servers.json")
}

// EnsureSystemDirs creates the config and data directories with root:pvpn
// ownership and mode 0750. Must be called as root (typically by the daemon).
// Also self-heals ownership on config.toml (root:pvpn 0660) and restricts
// session.enc / session.key to root:root 0600 so unprivileged pvpn-group
// users cannot read or decrypt session tokens.
func EnsureSystemDirs() error {
	grp, err := user.LookupGroup(SocketGroup)
	if err != nil {
		return fmt.Errorf("lookup group %q: %w (create it with: groupadd -r %s)", SocketGroup, err, SocketGroup)
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return fmt.Errorf("parse gid %q: %w", grp.Gid, err)
	}

	dirs := []string{ConfigDir(), DataDir()}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		if err := os.Chown(dir, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0750); err != nil {
			return fmt.Errorf("chmod %s: %w", dir, err)
		}
	}

	// Self-heal ownership of shared config so TUI (pvpn group) can read/save it.
	if _, err := os.Stat(ConfigFile()); err == nil {
		os.Chown(ConfigFile(), 0, gid)
		os.Chmod(ConfigFile(), 0660)
	}

	// Session secrets must be readable and writable only by root.
	FixRootOnlyOwnership(SessionFile(), SessionKeyFile())

	return nil
}

// EnsureDirs verifies that the config and data directories exist and are
// readable. Called by the TUI (unprivileged). Returns a helpful error if
// directories are missing or inaccessible. Does NOT verify write access —
// the shared config file is group-writable even when the directory is not.
func EnsureDirs() error {
	for _, dir := range []string{ConfigDir(), DataDir()} {
		info, err := os.Stat(dir)
		if os.IsNotExist(err) {
			return fmt.Errorf("%s does not exist — is pvpnd running? (sudo systemctl start pvpnd)", dir)
		}
		if err != nil {
			return fmt.Errorf("access %s: %w — are you in the %q group?", dir, err, SocketGroup)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}
	return nil
}

// FixFileOwnership sets the given paths to root:pvpn with mode 0660,
// so both the daemon and users in the pvpn group can access them.
// No-op if not running as root or the pvpn group doesn't exist.
func FixFileOwnership(paths ...string) {
	fixGroupPermissions(paths...)
}

// FixRootOnlyOwnership sets existing paths to root:root with mode 0600.
// No-op if not running as root.
func FixRootOnlyOwnership(paths ...string) {
	if os.Geteuid() != 0 {
		return
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chown(p, 0, 0)
			_ = os.Chmod(p, 0600)
		}
	}
}

func fixGroupPermissions(paths ...string) {
	if os.Getuid() != 0 {
		return
	}
	grp, err := user.LookupGroup(SocketGroup)
	if err != nil {
		return
	}
	gid, _ := strconv.Atoi(grp.Gid)
	for _, p := range paths {
		os.Chown(p, 0, gid)
		os.Chmod(p, 0660)
	}
}
