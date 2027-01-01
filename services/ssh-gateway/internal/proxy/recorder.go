// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/libs/go/platform/sessionrec"
)

// Session recording (EP-SSH-04, ADR-0023). Each session channel is
// recorded to an encrypted file while it runs, then uploaded to object
// storage and reported to the control plane (sessionrec). A channel whose
// recording cannot start is refused, and a recording that cannot be
// written ends its channel: when recording is enabled, no session runs
// unrecorded.

// Recorder records the session channels of connections.
type Recorder interface {
	// Begin prepares the recording of a channel of the connection g.
	Begin(ctx context.Context, g Grant, channel int) (ChannelRecording, error)
}

// ChannelRecording is the recording of one session channel.
type ChannelRecording interface {
	// Size records the terminal size asked for with pty-req, before the
	// recording starts.
	Size(cols, rows int)
	// Start begins the recording when the shell or command starts.
	Start(command string) error
	// Output records what the terminal displayed (it starts the recording
	// if needed).
	Output(p []byte) error
	// Resize records a window change.
	Resize(cols, rows int) error
	// Finish closes, uploads and reports the recording. It never fails the
	// channel: errors are logged and reported to the control plane.
	Finish()
}

// DataKeys gives recording data keys (openbao.Client).
type DataKeys = sessionrec.DataKeys

// Uploader stores objects (objectstore.Store).
type Uploader = sessionrec.Uploader

// RecordingReport is the gateway's report of one recording.
type RecordingReport = sessionrec.Report

// S3Recorder records to temporary files in Dir, then uploads to Objects.
type S3Recorder struct {
	Keys    DataKeys
	Objects Uploader
	// Storages, when set, says where each recording goes (ADR-0166).
	Storages sessionrec.Storages
	CP       ControlPlane
	Dir      string // temporary files; os.TempDir() when empty
	Log      *slog.Logger
	// Patience is how long a recording's report is retried while the
	// control plane cannot record it (reportPatience when 0).
	Patience time.Duration
	// UploadPatience is how long an upload is retried (Patience when 0).
	UploadPatience time.Duration

	retry time.Duration // first delay between upload attempts (tests shorten it)
	later time.Duration // delay between background upload attempts, 30 s when 0 (tests shorten it)

	once sync.Once
	rec  *sessionrec.Recorder
}

// reporter reports recordings to the gateway API.
type reporter struct{ cp ControlPlane }

func (r reporter) Report(ctx context.Context, org, connection string, rep sessionrec.Report) error {
	return r.cp.Recording(ctx, Grant{ID: connection, OrgID: org}, rep)
}

func (r *S3Recorder) recorder() *sessionrec.Recorder {
	r.once.Do(func() {
		patience := r.Patience
		if patience <= 0 {
			patience = reportPatience
		}
		r.rec = &sessionrec.Recorder{Keys: r.Keys, Objects: r.Objects, Storages: r.Storages, CP: reporter{r.CP}, Dir: r.Dir, Log: r.Log,
			Patience: patience, UploadPatience: r.UploadPatience, Transient: transient, Held: func(err error) bool { return Code(err) == "CONNECTION_STATE" },
			Retry: r.retry, Later: r.later}
	})
	return r.rec
}

// ObjectKey is where the recording of a channel is stored; the control
// plane derives the same key.
func ObjectKey(g Grant, channel int) string {
	return sessionrec.ObjectKey(g.OrgID, g.ID, channel)
}

// Begin gets a data key and opens the temporary file.
func (r *S3Recorder) Begin(ctx context.Context, g Grant, channel int) (ChannelRecording, error) {
	kind := ""
	if isDesktopMode(g.Mode) {
		// A desktop: Guacamole instructions, sizes in pixels (ADR-0067).
		kind = recording.KindGuacamole
	}
	c, err := r.recorder().Begin(ctx, g.OrgID, g.ID, channel, kind)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Resume settles what a previous run of the gateway left in Dir
// (ADR-0052), in the background; call it before the gateway takes
// connections.
func (r *S3Recorder) Resume() { r.recorder().Resume() }
