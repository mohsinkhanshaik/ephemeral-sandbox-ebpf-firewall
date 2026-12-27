package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// StateDir holds one file per sandbox. The sbx process that owns a sandbox
// keeps its file locked, so a file that can be locked belongs to an sbx that
// died (kill -9, OOM) without cleaning up. It is only accessible to root.
var StateDir = "/run/sbx"

// State describes a sandbox to other sbx processes.
type State struct {
	ID      string    `json:"id"`
	PID     int       `json:"pid"` // of the sbx process
	Command []string  `json:"command"`
	Started time.Time `json:"started"`
	Workdir string    `json:"workdir"`
	// Running is false for the remains of a sandbox whose sbx died.
	Running bool `json:"running"`
	Procs   int  `json:"procs"`
}

var idRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

func (s *Sandbox) saveState() error {
	if err := os.MkdirAll(StateDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", StateDir, err)
	}
	// Write and lock first, then give it its name: a file with the final name
	// is always complete and locked.
	f, err := os.CreateTemp(StateDir, ".new-*")
	if err != nil {
		return fmt.Errorf("create state file: %w", err)
	}
	b, err := json.Marshal(State{ID: s.cfg.ID, PID: os.Getpid(), Command: s.cfg.Command, Started: time.Now().UTC(), Workdir: s.Workdir})
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err == nil {
		err = os.Rename(f.Name(), statePath(s.cfg.ID))
	}
	if err != nil {
		os.Remove(f.Name())
		f.Close()
		return fmt.Errorf("write state file: %w", err)
	}
	s.state = f // keeps the lock until it is closed
	return nil
}

func (s *Sandbox) removeState() error {
	if s.state == nil {
		return nil
	}
	err := os.Remove(statePath(s.cfg.ID))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, s.state.Close())
}

func statePath(id string) string { return filepath.Join(StateDir, id+".json") }

// List returns every sandbox on the host, oldest first.
func List() ([]State, error) {
	var out []State
	err := each(func(st State, f *os.File) error {
		out = append(out, st)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	return out, err
}

// each calls fn for every state file. For a dead sandbox, f is locked by
// this process while fn runs.
func each(fn func(st State, f *os.File) error) error {
	names, err := filepath.Glob(filepath.Join(StateDir, "*.json"))
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if err := eachOne(name, fn); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(name), err))
		}
	}
	return errors.Join(errs...)
}

func eachOne(name string, fn func(State, *os.File) error) error {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // ended meanwhile
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var st State
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return err
	}
	if !idRe.MatchString(st.ID) || st.ID+".json" != filepath.Base(name) {
		return fmt.Errorf("unexpected sandbox ID %q", st.ID)
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	if err != nil && !errors.Is(err, unix.EWOULDBLOCK) {
		return err
	}
	st.Running = err != nil
	if !st.Running {
		if _, err := os.Stat(name); err != nil {
			return nil // it ended normally between open and lock
		}
	}
	pids, _ := (&Sandbox{CgroupPath: filepath.Join(CgroupRoot, st.ID)}).pids()
	st.Procs = len(pids)
	return fn(st, f)
}

// Stop asks the sbx process that owns a sandbox to end it.
func Stop(id string) error {
	found := false
	err := each(func(st State, _ *os.File) error {
		if st.ID != id {
			return nil
		}
		if !st.Running {
			return errors.New("not running (its sbx process died); use \"sbx gc\"")
		}
		found = true
		return unix.Kill(st.PID, unix.SIGTERM)
	})
	if err == nil && !found {
		return fmt.Errorf("no sandbox %q", id)
	}
	return err
}

// GC removes what dead sbx processes left behind: remaining processes, the
// cgroup and the workspace. It returns the sandboxes it removed.
func GC() ([]State, error) {
	var out []State
	err := each(func(st State, f *os.File) error {
		if st.Running {
			return nil
		}
		s := &Sandbox{cfg: Config{ID: st.ID}, CgroupPath: filepath.Join(CgroupRoot, st.ID)}
		// Only ever delete a directory sbx made for this very sandbox.
		if filepath.IsAbs(st.Workdir) && strings.HasPrefix(filepath.Base(st.Workdir), "sbx-"+st.ID+"-") {
			mounted, err := isMountpoint(st.Workdir)
			if err != nil {
				return err
			}
			s.Workdir, s.mounted = st.Workdir, mounted
		}
		if err := s.Cleanup(); err != nil {
			return err
		}
		out = append(out, st)
		return os.Remove(f.Name())
	})
	return out, err
}

func isMountpoint(dir string) (bool, error) {
	var a, b unix.Stat_t
	if err := unix.Lstat(dir, &a); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := unix.Lstat(filepath.Dir(dir), &b); err != nil {
		return false, err
	}
	return a.Dev != b.Dev, nil
}
