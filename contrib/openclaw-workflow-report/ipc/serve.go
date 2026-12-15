// Package workflowreportipc implements the bounded private stream protocol
// used by the host to call ClawScan's report operation. It opens no listener.
package workflowreportipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/openclaw/clawscan/internal/workflowreport"
)

const maxFrame = 16 << 10

type request struct {
	Version int                  `json:"version"`
	Method  string               `json:"method"`
	Scope   workflowreport.Scope `json:"scope"`
}
type result struct {
	Version int                     `json:"version"`
	Report  *workflowreport.Receipt `json:"report"`
	Error   string                  `json:"error,omitempty"`
}

// ServeOne consumes one private, EOF-delimited request. The caller sets the
// authenticated owner's Host callbacks and closes stdin after writing. This
// protocol never accepts or constructs host authority.
func ServeOne(ctx context.Context, in io.Reader, out io.Writer, host workflowreport.Host) error {
	reply := result{Version: 1}
	body, err := io.ReadAll(io.LimitReader(in, maxFrame+1))
	if err != nil || len(body) > maxFrame {
		reply.Error = "invalid_request"
		return json.NewEncoder(out).Encode(reply)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var req request
	var extra any
	if decoder.Decode(&req) != nil || decoder.Decode(&extra) != io.EOF || decoder.InputOffset() > maxFrame || req.Version != 1 {
		reply.Error = "invalid_request"
		return json.NewEncoder(out).Encode(reply)
	}
	var receipt workflowreport.Receipt
	err = nil
	switch req.Method {
	case "start":
		receipt, err = host.Start(ctx, req.Scope)
	case "get":
		receipt, err = host.Get(ctx, req.Scope)
		if errors.Is(err, os.ErrNotExist) {
			return json.NewEncoder(out).Encode(reply)
		}
	default:
		reply.Error = "invalid_request"
		return json.NewEncoder(out).Encode(reply)
	}
	if err != nil {
		reply.Error = "unavailable"
	} else {
		reply.Report = &receipt
	}
	return json.NewEncoder(out).Encode(reply)
}
