// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"text/tabwriter"

	"mmp/common/payload"
	"mmp/server/internal/artifacts"
	"mmp/server/internal/config"
)

// artifactCmd is mmp-admin artifact upload FILE | list (slice 7: the artifact store).
func artifactCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("artifact "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	asJSON := fs.Bool("json", false, "list: JSON")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	st := &artifacts.Store{DB: d, Dir: cfg.Artifacts.Dir}
	switch sub {
	case "upload":
		if fs.NArg() != 1 {
			die(errors.New("artifact upload FILE"))
		}
		sum, n, err := st.Upload(ctx, fs.Arg(0), "admin:"+os.Getenv("USER"))
		if err != nil {
			die(err)
		}
		fmt.Printf("artifact sha256:%s (%d bytes)\nurl %s%s\n", sum, n, artifactOrigin(cfg), sum)
	case "list":
		l, err := st.List(ctx)
		if err != nil {
			die(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(l)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "SHA256\tSIZE\tNAME\tUPLOADED")
		for _, a := range l {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s by %s\n", a.SHA256, a.Size, a.Name, a.UploadedAt, a.UploadedBy)
		}
		tw.Flush()
	default:
		usage()
	}
}

// artifactOrigin is the default origin of the artifact listener: https://<first public name>:<port>/v1/artifacts/.
func artifactOrigin(cfg *config.Config) string {
	host := "localhost"
	if len(cfg.PublicNames) > 0 {
		host = cfg.PublicNames[0]
	}
	_, port, err := net.SplitHostPort(cfg.Listen.Artifacts)
	if err != nil || port == "" || port == "443" {
		return "https://" + host + "/v1/artifacts/"
	}
	return "https://" + host + ":" + port + "/v1/artifacts/"
}

// clientUpdateTask builds a client.update TASK payload (Common 5.4, D24; LLD Client 8.9) for an uploaded package.
func clientUpdateTask(cfg *config.Config, sum, origin, taskID, version string, security int64, oses []string, timeout int64) (payload.Task, error) {
	sum = strings.TrimPrefix(sum, "sha256:")
	if origin == "" {
		origin = artifactOrigin(cfg)
	}
	if version == "" || len(oses) == 0 {
		return payload.Task{}, errors.New("client-update: --version and --os FAMILY=MIN_VERSION are required")
	}
	t := payload.Task{TaskID: taskID, Version: version, Name: "MMP client " + version,
		Description: "Installs the MMP client package sha256:" + sum + " (client.update, LLD Client 8.9)",
		Kind:        "builtin", Action: "client.update", Params: map[string]payload.ParamSpec{}, Risk: "privileged", Reboot: "never",
		Network: "artifact", TimeoutS: timeout, Output: payload.TaskOutput{Format: "text"},
		Artifact:     &payload.ArtifactSpec{Origins: []string{origin}, Identity: map[string]any{"type": "sha256", "value": "sha256:" + sum}},
		ClientTarget: &payload.ClientTarget{Version: version, SecurityVersion: security}}
	for _, o := range oses {
		fam, min, ok := strings.Cut(o, "=")
		if !ok {
			return payload.Task{}, fmt.Errorf("--os %s: FAMILY=MIN_VERSION", o)
		}
		t.OS = append(t.OS, payload.TaskOS{Family: fam, MinVersion: min})
	}
	return t, nil
}
