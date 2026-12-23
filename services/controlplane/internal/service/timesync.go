// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"flag"
	"fmt"
	"strconv"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/timesync"
)

// TimeSyncCommand is the host's side of the time synchronization chosen in
// the console (ADR-0156): the bastionos command on each host reads what to
// apply with "desired" and says what its time daemon reports with
// "report". It needs the database only.
var TimeSyncCommand = app.Command{
	Name:    "timesync",
	Summary: "hosts' NTP sources (ADR-0156): \"timesync desired\" prints them, \"timesync report\" records a host's clock",
	Run:     runTimeSync,
}

const timeSyncUsage = `usage:
  controlplane timesync desired
  controlplane timesync report --node NAME --daemon chrony|timesyncd|none [--managed] [--synchronized]
                               [--source NAME] [--offset-ms N] [--error TEXT]`

func runTimeSync(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(env.Stderr, timeSyncUsage)
		return 2
	}
	switch args[0] {
	case "desired":
		if len(args) != 1 {
			fmt.Fprintln(env.Stderr, timeSyncUsage)
			return 2
		}
		db, ok := openAdminDB(ctx, env)
		if !ok {
			return 1
		}
		defer db.Close()
		st, err := timesync.New(db).Settings(ctx)
		if err != nil {
			env.Logger.Error("timesync desired", "error", err.Error())
			return 1
		}
		if err := timesync.WriteDesired(env.Stdout, st); err != nil {
			return 1
		}
		return 0
	case "report":
		fs := flag.NewFlagSet("timesync report", flag.ContinueOnError)
		fs.SetOutput(env.Stderr)
		h := timesync.Host{}
		fs.StringVar(&h.Node, "node", "", "this host's name (required)")
		fs.StringVar(&h.Daemon, "daemon", "", "chrony, timesyncd or none (required)")
		fs.BoolVar(&h.Managed, "managed", false, "the daemon follows the console's sources")
		fs.BoolVar(&h.Synchronized, "synchronized", false, "the clock is synchronized")
		fs.StringVar(&h.Source, "source", "", "the source the clock follows")
		offset := fs.String("offset-ms", "", "the offset from that source, in milliseconds")
		fs.StringVar(&h.Error, "error", "", "what went wrong, if anything")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 || h.Node == "" || h.Daemon == "" {
			fmt.Fprintln(env.Stderr, timeSyncUsage)
			return 2
		}
		if *offset != "" {
			v, err := strconv.ParseFloat(*offset, 64)
			if err != nil {
				fmt.Fprintf(env.Stderr, "timesync report: --offset-ms %q: a number\n", *offset)
				return 2
			}
			h.OffsetMS = &v
		}
		db, ok := openAdminDB(ctx, env)
		if !ok {
			return 1
		}
		defer db.Close()
		if err := timesync.New(db).Report(ctx, h); err != nil {
			env.Logger.Error("timesync report", "error", err.Error())
			return 1
		}
		return 0
	}
	fmt.Fprintln(env.Stderr, timeSyncUsage)
	return 2
}
