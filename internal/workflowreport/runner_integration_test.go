package workflowreport

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"github.com/openclaw/clawscan/internal/runner"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type approvedReportFixture struct{ t *testing.T }

func (f approvedReportFixture) ID() string                                             { return "trivy" }
func (f approvedReportFixture) Requirements(map[string]string) []runner.EnvRequirement { return nil }
func (f approvedReportFixture) Info() runner.ScannerInfo                               { return runner.ScannerInfo{ID: "trivy"} }
func (f approvedReportFixture) InstallPlan() runner.InstallPlan                        { return runner.InstallPlan{} }
func (f approvedReportFixture) SupportsTargetKind(s string) bool                       { return s == "repository-snapshot" }
func (f approvedReportFixture) Run(_ runner.ExternalScannerRunner, target, started string) (runner.ScannerResult, error) {
	b, e := os.ReadFile(filepath.Join(target, "nested/README.md"))
	if e != nil || string(b) != "approved" {
		f.t.Fatalf("wrong materialized input: %q %v", b, e)
	}
	return runner.ScannerResult{Status: "completed", StartedAt: started, Raw: []byte(`{"SchemaVersion":2,"Results":[{"Target":"nested/README.md","Class":"secret"},{"Target":"example.yml","Class":"config"}]}`)}, nil
}

type noExternalCommand struct{}

func (noExternalCommand) Run(string, []string, string, time.Duration) (runner.CommandOutput, error) {
	return runner.CommandOutput{}, errors.New("fixtures must not execute external commands")
}
func TestRealRunnerRoutesApprovedRepositoryToRegistryAdapter(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	src := []byte("approved")
	if e := w.WriteHeader(&tar.Header{Name: "nested/README.md", Mode: 0644, Size: int64(len(src))}); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write(src); e != nil {
		t.Fatal(e)
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	p := []byte("trusted-policy")
	c := strings.Repeat("a", 40)
	s := Scope{"run", "local:repo", c, c, c, hash(b.Bytes()), hash(p), "op"}
	registry, e := runner.NewScannerRegistry(approvedReportFixture{t})
	if e != nil {
		t.Fatal(e)
	}
	h := repositoryHost(privateTestDir(t), func(context.Context, Scope, bool) error { return nil },
		func(context.Context, Scope) (Ready, error) {
			return Ready{s, b.Bytes(), p, []string{"secret", "misconfig"}}, nil
		},
		func(selected []byte) (runner.Options, error) {
			if !bytes.Equal(selected, p) {
				t.Fatal("wrong policy")
			}
			return runner.Options{Scanners: []string{"trivy"}, ScannerRegistry: registry, Sandbox: runner.SandboxOptions{Mode: "docker", Image: "fixture@sha256:" + strings.Repeat("a", 64)}, DiscoverConfig: true}, nil
		},
		InterpretTrivy, func(o runner.Options, c runner.RunContext) (runner.Artifact, error) {
			if o.DiscoverConfig || !o.Sandbox.NoNetwork {
				t.Fatal("unprotected policy")
			}
			c.CommandRunner = noExternalCommand{}
			return runner.Run(o, c)
		})
	r, e := h.Start(context.Background(), s)
	if e != nil || r.Status != "completed" || r.Outcome != "clean" {
		t.Fatalf("%+v %v", r, e)
	}
}
