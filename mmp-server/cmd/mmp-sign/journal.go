// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mmp/common/envelope"
	"mmp/server/internal/signjournal"
)

// runLog appends one line per run to <home>/mmp-sign.log (N258): time, command, and the state of the key store copy
// of the journal head, so a copy that disappears (as on the admin workstation on 23 Nov) shows when it went.
func runLog(cmd string) {
	home := defaultHomeFromArgs()
	cfg := loadConfigQuiet(home)
	if cfg.InstallationID == "" {
		return
	}
	j, err := signjournal.Open(filepath.Join(home, "journal", cfg.InstallationID), cfg.InstallationID, cfg.keystore(home))
	state := ""
	if err != nil {
		state = "journal unreadable: " + err.Error()
	} else {
		state = j.State().String()
	}
	line := fmt.Sprintf("%s %s: key store copy %s\n", time.Now().UTC().Format(time.RFC3339), cmd, state)
	f, err := os.OpenFile(filepath.Join(home, "mmp-sign.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	f.WriteString(line)
	f.Close()
}

// defaultHomeFromArgs is --home from the command line (any position), else the default.
func defaultHomeFromArgs() string {
	for i, a := range os.Args {
		if v, ok := strings.CutPrefix(a, "--home="); ok {
			return v
		}
		if (a == "--home" || a == "-home") && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	return defaultHome()
}

func loadConfigQuiet(home string) Config {
	var c Config
	defer func() { recover() }()
	b, err := os.ReadFile(filepath.Join(home, "config.json"))
	if err != nil {
		return c
	}
	json.Unmarshal(b, &c)
	return c
}

// journalVerify is mmp-sign journal verify (N258): the hash chain, every entry's envelope against its digest, and
// the key store copy of the head. It changes nothing; exit 1 when anything is wrong.
func journalVerify(home string, cfg Config, inst string) {
	j := journalOf(home, cfg, inst)
	fmt.Printf("journal      %s\nentries      %d (first revocation seq covered: %d)\n", j.Dir, len(j.Entries), j.Start)
	kinds := map[string]int{}
	for _, e := range j.Entries {
		kinds[e.Kind]++
	}
	fmt.Printf("kinds        %v\n", kinds)
	if n := len(j.Entries); n > 0 {
		fmt.Printf("head         %s (entry %d: %s %s)\n", j.Entries[n-1].Hash, n, j.Entries[n-1].Kind, j.Entries[n-1].Ref)
	}
	problems := j.CheckChain(func(b []byte) (string, error) {
		o, _, err := envelope.Open(b, inst)
		if err != nil {
			return "", err
		}
		return o.DigestString(), nil
	})
	st := j.State()
	fmt.Printf("key store    %s: %s\n", j.Keystore.Name(), st)
	switch st.State {
	case "present", "empty":
	case "ahead":
		problems = append(problems, "the key store copy is behind the journal (an earlier run stopped before updating it); the next sign updates it")
	case "missing":
		problems = append(problems, "the key store copy is gone; check the journal, then sign with --confirm-keystore-missing (N258)")
	default:
		problems = append(problems, "the key store copy doesn't match the journal: a cut or replaced journal? (mmp-sign refuses to sign until you confirm a restore)")
	}
	if len(problems) == 0 {
		fmt.Println("result       OK: hash chain intact, every envelope matches its entry, key store copy matches")
		return
	}
	for _, p := range problems {
		fmt.Println("PROBLEM     ", p)
	}
	os.Exit(1)
}
