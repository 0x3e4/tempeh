package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/backup"
)

// Snapshots of the setup over the admin API: tempeh ctl backup
// ls|create|show|restore|export|import|rm.

const backupUsage = "usage: tempeh ctl backup ls | create [name] | show <id> | restore <id> [-at A] [-passphrase-file F] <section>...|all | " +
	"export <id> [-o file] [-secrets [-passphrase-file F]] | import <file> | rm <id>"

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
	case args[0] == "export" && len(args) >= 2:
		return c.exportBackup(args[1], args[2:])
	case args[0] == "import" && len(args) == 2:
		return c.importBackup(args[1])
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
	passFile := fs.String("passphrase-file", "", "for secrets: a file whose first line is the passphrase (else TEMPEH_BACKUP_PASSPHRASE)")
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
		req.Expect[s.Key] = s.Version
	}
	req.Sections = sections
	if all {
		var refused []string
		req.Sections, refused = sectionsForAll(v.Sections)
		if len(refused) > 0 {
			fmt.Fprintf(os.Stderr, "left as they are, though the snapshot has them otherwise: %s; tempeh ctl backup show %s says why\n", clean(strings.Join(refused, ", ")), id)
		}
		if len(req.Sections) == 0 {
			if len(refused) > 0 {
				fmt.Println("nothing restored")
			} else {
				fmt.Println("nothing to restore: the setup now is what the snapshot holds")
			}
			return nil
		}
	}
	for _, s := range req.Sections {
		if s == "secrets" {
			p, err := passphrase(*passFile)
			if err != nil {
				return err
			}
			req.Passphrase = p
		}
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
		if out.Secrets > 0 {
			fmt.Printf("%d secrets and tokens set; those set before under their names are gone, a snapshot keeps no secrets\n", out.Secrets)
		}
	})
	return nil
}

// sectionsForAll are the sections "all" puts back, every one that differs,
// and those that differ but may not be put back. The sealed secrets are in
// neither: they are named on their own.
func sectionsForAll(sections []api.BackupSection) (take, refused []string) {
	for _, s := range sections {
		switch {
		case s.State == "same" || s.Key == "secrets":
		case s.Refused != "":
			refused = append(refused, s.Key)
		default:
			take = append(take, s.Key)
		}
	}
	return take, refused
}

// passphrase is the one from file (its first line), or else from
// TEMPEH_BACKUP_PASSPHRASE: never an argument, which the shell's history
// and the process list keep.
func passphrase(file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		line, _, _ := strings.Cut(string(b), "\n")
		return strings.TrimRight(line, "\r"), nil
	}
	if p := os.Getenv("TEMPEH_BACKUP_PASSPHRASE"); p != "" {
		return p, nil
	}
	return "", errors.New("no passphrase: -passphrase-file, or TEMPEH_BACKUP_PASSPHRASE")
}

// raw makes a call whose answer is not JSON (an archive): what it sends is
// sent as it is, what comes back is returned as it is.
func (c *ctl) raw(method, path, ctype string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, backup.MaxImport+1))
	if err != nil {
		return nil, err
	}
	if len(data) > backup.MaxImport {
		return nil, errors.New("the answer is larger than a snapshot's archive may be: nothing written")
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return data, nil
}

// exportBackup writes the snapshot as an archive to a file, never over
// one. With -secrets, the secrets set now and the API tokens go in,
// sealed with the passphrase.
func (c *ctl) exportBackup(id string, args []string) error {
	fs := flag.NewFlagSet("backup export", flag.ExitOnError)
	out := fs.String("o", "tempeh-"+id+".tar.gz", "the file to write")
	secrets := fs.Bool("secrets", false, "seal the secrets set on the dashboard and the API tokens into it")
	passFile := fs.String("passphrase-file", "", "a file whose first line is the passphrase (else TEMPEH_BACKUP_PASSPHRASE)")
	fs.Parse(args)
	path := "/v1/backups/" + url.PathEscape(id) + "/export"
	var data []byte
	var err error
	if *secrets {
		p, perr := passphrase(*passFile)
		if perr != nil {
			return perr
		}
		body, _ := json.Marshal(api.BackupExport{Passphrase: p})
		data, err = c.raw("POST", path, "application/json", bytes.NewReader(body))
	} else {
		data, err = c.raw("GET", path, "", nil)
	}
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("snapshot %s written to %s (%d bytes)", id, *out, len(data))
	if *secrets {
		fmt.Print(", with the secrets sealed")
	}
	fmt.Println()
	return nil
}

// importBackup takes an export in as a snapshot of its own.
func (c *ctl) importBackup(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := c.raw("POST", "/v1/backups/import", "application/gzip", f)
	if err != nil {
		return err
	}
	var m backup.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	c.result(m, func() {
		fmt.Printf("taken in as snapshot %s", m.ID)
		if m.From != "" {
			fmt.Printf(", from %s", clean(m.From))
		}
		fmt.Println()
		for _, f := range m.Files {
			if f.Path == backup.SecretsPath {
				fmt.Println("it holds sealed secrets: restore them with tempeh ctl backup restore", m.ID, "-passphrase-file F secrets")
			}
		}
	})
	return nil
}
