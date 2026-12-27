package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/sandbox"
)

// Commands that look at sandboxes started by other sbx processes.

func needRoot(cmd string) bool {
	if os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "sbx %s: must run as root\n", cmd)
		return true
	}
	return false
}

func list(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print a JSON array")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if needRoot("list") {
		return 125
	}
	all, err := sandbox.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbx list: %v\n", err)
	}
	if *asJSON {
		if all == nil {
			all = []sandbox.State{}
		}
		_ = json.NewEncoder(os.Stdout).Encode(all)
	} else {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATE\tAGE\tPROCS\tCOMMAND")
		for _, s := range all {
			state := "running"
			if !s.Running {
				state = "dead"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", s.ID, state, time.Since(s.Started).Round(time.Second), s.Procs, printable(s.Command))
		}
		_ = w.Flush()
	}
	if err != nil {
		return 1
	}
	return 0
}

// printable quotes arguments that could play tricks with the terminal.
func printable(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		q := fmt.Sprintf("%q", a)
		if a != "" && q == `"`+a+`"` && !strings.ContainsAny(a, " ") {
			q = a
		}
		out[i] = q
	}
	s := strings.Join(out, " ")
	if r := []rune(s); len(r) > 80 {
		s = string(r[:77]) + "..."
	}
	return s
}

func kill(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: sbx kill ID...")
		return 2
	}
	if needRoot("kill") {
		return 125
	}
	code := 0
	for _, id := range args {
		if err := sandbox.Stop(id); err != nil {
			fmt.Fprintf(os.Stderr, "sbx kill: %v\n", err)
			code = 1
		}
	}
	return code
}

func gc(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: sbx gc")
		return 2
	}
	if needRoot("gc") {
		return 125
	}
	removed, err := sandbox.GC()
	for _, s := range removed {
		fmt.Printf("removed %s (%s)\n", s.ID, printable(s.Command))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbx gc: %v\n", errors.Join(err))
		return 1
	}
	return 0
}
