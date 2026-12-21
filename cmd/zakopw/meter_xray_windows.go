package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
	"zakopw/internal/xray/meter"
)

type meterKey struct{}
type meterRequest struct {
	details bool
	reply   chan meterResult
}
type meterResult struct {
	snapshot *coreStats
	err      error
}
type meterSession struct {
	requests chan meterRequest
	done     chan struct{}
}

func withTrafficSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, meterKey{}, &meterSession{make(chan meterRequest), make(chan struct{})})
}

// Only the read end of the request pipe and write end of the response
// pipe reach this child. Never mix structured records with Xray's logs.
func startMeteredCore(ctx context.Context, cmd *exec.Cmd) error {
	s, ok := ctx.Value(meterKey{}).(*meterSession)
	if !ok {
		return errors.New("missing Xray meter session")
	}
	childIn, requests, err := os.Pipe()
	if err != nil {
		return err
	}
	defer childIn.Close()
	responses, childOut, err := os.Pipe()
	if err != nil {
		requests.Close()
		return err
	}
	defer childOut.Close()
	started := false
	defer func() {
		if !started {
			requests.Close()
			responses.Close()
		}
	}()
	cmd.Env = append(cmd.Environ(), "ZAKOPW_LAB_FAKEIP=1")
	for key, file := range map[string]*os.File{meter.RequestEnv: childIn, meter.ReplyEnv: childOut} {
		h := file.Fd()
		if err := windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return err
		}
		cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(h))
		cmd.Env = append(cmd.Env, key+"="+strconv.FormatUint(uint64(h), 10))
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	started = true
	go s.serve(ctx, requests, responses)
	return nil
}

// One worker owns the request stream. A slow snapshot can time out at
// the caller without leaving an unconsumed reply for the next command.
// Closing the child's job also releases a blocked pipe read.
func (s *meterSession) serve(ctx context.Context, requests, responses *os.File) {
	defer close(s.done)
	defer requests.Close()
	defer responses.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-s.requests:
			h, rows, err := meter.Read(responses, requests, req.details)
			if err != nil {
				req.reply <- meterResult{err: err}
				if !errors.Is(err, meter.ErrLimit) {
					return
				}
				continue
			}
			snapshot := &coreStats{DownloadTotal: h.Down, UploadTotal: h.Up, Connections: make([]coreFlow, len(rows))}
			for i, r := range rows {
				f := &snapshot.Connections[i]
				f.serial = r.ID
				f.Upload, f.Download = r.Up, r.Down
				f.Chains = []string{"upstream"}
				f.Metadata.Type = "tun/capture"
				f.Metadata.Network = "tcp"
				if r.UDP {
					f.Metadata.Network = "udp"
				}
				f.Metadata.SourcePort = strconv.Itoa(int(r.Local))
				f.Metadata.DestinationPort = strconv.Itoa(int(r.Remote))
			}
			req.reply <- meterResult{snapshot: snapshot}
		}
	}
}

func trafficSnapshot(ctx context.Context, details bool) (*coreStats, error) {
	s, ok := ctx.Value(meterKey{}).(*meterSession)
	if !ok {
		return nil, errors.New("missing Xray meter session")
	}
	req := meterRequest{details, make(chan meterResult, 1)}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, errors.New("Xray meter closed")
	case s.requests <- req:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-req.reply:
		return r.snapshot, r.err
	}
}
