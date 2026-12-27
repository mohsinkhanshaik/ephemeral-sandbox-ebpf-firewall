package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStateFiles(t *testing.T) {
	StateDir = t.TempDir()
	s := &Sandbox{cfg: Config{ID: "0123abcd", Command: []string{"true"}}, Workdir: "/nonexistent"}
	if err := s.saveState(); err != nil {
		t.Fatal(err)
	}
	all, err := List()
	if err != nil || len(all) != 1 || !all[0].Running || all[0].PID != os.Getpid() {
		t.Fatalf("list = %+v, %v", all, err)
	}
	if gone, err := GC(); err != nil || len(gone) != 0 {
		t.Fatalf("gc touched a running sandbox: %+v, %v", gone, err)
	}

	s.state.Close() // what the kernel does when sbx dies
	if all, _ = List(); len(all) != 1 || all[0].Running {
		t.Fatalf("list = %+v", all)
	}
	if err := Stop("0123abcd"); err == nil {
		t.Fatal("stopped a dead sandbox")
	}
	if gone, err := GC(); err != nil || len(gone) != 1 {
		t.Fatalf("gc = %+v, %v", gone, err)
	}
	if left, _ := os.ReadDir(StateDir); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}

// A state file must not be able to direct gc at anything but a sandbox.
func TestGCOnlyRemovesWorkspaces(t *testing.T) {
	StateDir = t.TempDir()
	victim := t.TempDir()
	keep := filepath.Join(victim, "keep")
	_ = os.WriteFile(keep, nil, 0o600)
	for name, content := range map[string]string{
		"00000001.json": `{"id":"00000001","workdir":"` + victim + `"}`,
		"00000002.json": `{"id":"../../x","workdir":"` + victim + `"}`,
		"00000003.json": `{"id":"00000004","workdir":"` + victim + `"}`,
		"00000005.json": `not json`,
	} {
		_ = os.WriteFile(filepath.Join(StateDir, name), []byte(content), 0o600)
	}
	if _, err := GC(); err == nil {
		t.Error("bad state files not reported")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("gc deleted a directory that is not a workspace")
	}
}
