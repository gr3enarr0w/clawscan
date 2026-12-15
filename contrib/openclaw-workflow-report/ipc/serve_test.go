package workflowreportipc

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/clawscan/internal/workflowreport"
)

func TestIPCFixtureProcess(t *testing.T) {
	if os.Getenv("CLAWSCAN_REPORT_IPC_TEST") != "1" {
		return
	}
	c := strings.Repeat("a", 40)
	d := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	s := workflowreport.Scope{RunID: "run", RepositoryID: "local:fixture", BaseCommit: c, Commit: c, GitTree: c, SnapshotSHA256: d, PolicySHA256: d, OperationID: "operation"}
	root := os.Getenv("CLAWSCAN_REPORT_FIXTURE_ROOT")
	host := workflowreport.Host{Root: root, Authorize: func(_ context.Context, p workflowreport.Scope, _ bool) error {
		if p != s {
			return errors.New("fixture authority does not match scope")
		}
		return nil
	}, Resolve: func(context.Context, workflowreport.Scope) (workflowreport.Ready, error) {
		return workflowreport.Ready{Scope: s, Snapshot: []byte("fixture"), Policy: []byte("fixture"), RequiredDetectors: []string{"secret"}}, nil
	}, Scan: func(context.Context, workflowreport.Ready) (workflowreport.Evidence, error) {
		f, e := os.OpenFile(filepath.Join(root, "fixture-launch"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return workflowreport.Evidence{}, e
		}
		if e = f.Close(); e != nil {
			return workflowreport.Evidence{}, e
		}
		return workflowreport.Evidence{ObservedDetectors: []string{"secret"}, Findings: 1, Complete: true, Raw: []byte(`{"fixture":"report"}`)}, nil
	}}
	if e := ServeOne(context.Background(), os.Stdin, os.Stdout, host); e != nil {
		os.Exit(2)
	}
	// This subprocess is the test's private fixture app; don't add test log lines.
	os.Exit(0)
}
