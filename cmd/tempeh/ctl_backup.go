package main

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/backup"
)

// Snapshots of the setup over the admin API: tempeh ctl backup
// ls|create|show|restore|rm.

const backupUsage = "usage: tempeh ctl backup ls | create [name] | show <id> | restore <id> [-at A] <section>...|all | rm <id>"

func (c *ctl) backup(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", backupUsage)
	}
	switch {
	case args[0] == "ls" && len(args) == 1:
		var l []backup.Listed
		if err := c.quiet("GET", "/v1/backups", nil, &l); err != nil {
			return err
		}
		c.result(l, func() {
			if len(l) == 0 {
				fmt.Println("no snapshot kept")
				return
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tMADE\tBY\tFILES\tNAME")
			for _, s := range l {
				if s.Error != "" {
					fmt.Fprintf(tw, "%s\t\t\t\tcannot be read: %s\n", s.ID, clean(s.Error))
					continue
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", s.ID, s.Created.Local().Format("2006-01-02 15:04"), clean(s.By), len(s.Files), clean(s.Name))
			}
			tw.Flush()
		})
		return nil
	case args[0] == "create" && len(args) <= 2:
		var m backup.Manifest
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		if err := c.quiet("POST", "/v1/backups", api.BackupCreate{Name: name}, &m); err != nil {
			return err
		}
		c.result(m, func() { fmt.Printf("snapshot %s made: %d files\n", m.ID, len(m.Files)) })
		return nil
	case args[0] == "show" && len(args) == 2:
		var v api.BackupView
		if err := c.quiet("GET", "/v1/backups/"+url.PathEscape(args[1]), nil, &v); err != nil {
			return err
		}
		c.result(v, func() { printBackup(v) })
		return nil
	case args[0] == "restore" && len(args) >= 3:
		return c.restoreBackup(args[1], args[2:])
	case args[0] == "rm" && len(args) == 2:
		if err := c.do("DELETE", "/v1/backups/"+url.PathEscape(args[1]), nil, nil); err != nil {
			return err
		}
		if !c.json {
			fmt.Println("snapshot", args[1], "removed")
		}
		return nil
	}
	return fmt.Errorf("%s", backupUsage)
}

func printBackup(v api.BackupView) {
	fmt.Printf("snapshot %s (%s), made %s", v.ID, v.Kind, v.Created.Local().Format("2006-01-02 15:04:05"))
	if v.By != "" {
		fmt.Printf(" by %s", clean(v.By))
	}
	if v.Version != "" {
		fmt.Printf(" with tempeh %s", clean(v.Version))
	}
	fmt.Println()
	if v.Name != "" {
		fmt.Println("name:", clean(v.Name))
	}
	if !v.Writes {
		fmt.Println("tempeh.yaml cannot be written here:", clean(v.Why))
	}
	if v.ConfigError != "" {
		fmt.Println("tempeh.yaml's settings cannot be set against the snapshot's:", clean(v.ConfigError))
	}
	fmt.Println()
	differ := 0
	for _, s := range v.Sections {
		what := s.State
		switch {
		case s.Local:
			what += ", a setting of this machine: not restored"
		case s.Refused != "":
			what += ", not restored: " + clean(s.Refused)
		}
		fmt.Printf("%-24s %s\n", s.Key, what)
		if s.State != "same" {
			differ++
		}
	}
	for _, s := range v.Sections {
		if s.Diff == "" {
			continue
		}
		fmt.Printf("\n== %s (%s)\n", s.Key, s.State)
		for _, l := range strings.Split(s.Diff, "\n") {
			fmt.Println(clean(l))
		}
	}
	if differ == 0 {
		fmt.Println("\nthe setup now is what the snapshot holds")
		return
	}
	fmt.Printf("\nto restore on what this showed: tempeh ctl backup restore %s -at %s <section>...|all\n", v.ID, v.At)
}

// restoreBackup puts the sections back. With -at (what show printed), only
// on the setup show saw: anything changed since, a comment too, and it is
// refused. Without, on the setup as it is when the command runs: each
// section on its version then, so one changed in between is refused.
func (c *ctl) restoreBackup(id string, args []string) error {
	fs := flag.NewFlagSet("backup restore", flag.ExitOnError)
	at := fs.String("at", "", "the setup as show saw it (its last line names it)")
	fs.Parse(args)
	sections := fs.Args()
	if len(sections) == 0 {
		return fmt.Errorf("%s", backupUsage)
	}
	var v api.BackupView
	if err := c.quiet("GET", "/v1/backups/"+url.PathEscape(id), nil, &v); err != nil {
		return err
	}
	if *at != "" && *at != v.At {
		return fmt.Errorf("the setup changed since show: tempeh ctl backup show %s shows it as it is now", id)
	}
	req := api.BackupRestore{Expect: map[string]string{}, At: *at}
	all := len(sections) == 1 && sections[0] == "all"
	for _, s := range v.Sections {
		if all && s.Refused == "" && s.State != "same" {
			req.Sections = append(req.Sections, s.Key)
		}
		req.Expect[s.Key] = s.Version
	}
	if !all {
		req.Sections = sections
	}
	if len(req.Sections) == 0 {
		fmt.Println("nothing to restore: the setup now is what the snapshot holds")
		return nil
	}
	var out api.BackupRestored
	if err := c.quiet("POST", "/v1/backups/"+url.PathEscape(id)+"/restore", req, &out); err != nil {
		return err
	}
	c.result(out, func() {
		if len(out.Restored) == 0 {
			fmt.Println("nothing to restore: those sections are as the snapshot holds them")
			return
		}
		fmt.Printf("restored %s from %s; what was there before is snapshot %s\n", strings.Join(out.Restored, ", "), id, out.Before)
	})
	return nil
}
