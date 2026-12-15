package workflowreport

import (
	"archive/tar"
	"bytes"
	"context"
	"github.com/openclaw/clawscan/internal/runner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryOperationUsesOnlyMaterializedApprovedSnapshot(t *testing.T) {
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
	commit := strings.Repeat("a", 40)
	s := Scope{"run", "local:repo", commit, commit, commit, hash(b.Bytes()), hash(p), "op"}
	h := repositoryHost(privateTestDir(t), func(context.Context, Scope, bool) error { return nil },
		func(context.Context, Scope) (Ready, error) {
			return Ready{s, b.Bytes(), p, []string{"secret", "misconfig"}}, nil
		},
		func(selected []byte) (runner.Options, error) {
			if !bytes.Equal(selected, p) {
				t.Fatal("wrong policy")
			}
			return runner.Options{Scanners: []string{"trivy"}, Sandbox: runner.SandboxOptions{Mode: "docker", Image: "trivy-fixture@sha256:" + strings.Repeat("a", 64)}, DiscoverConfig: true}, nil
		}, InterpretTrivy,
		func(o runner.Options, c runner.RunContext) (runner.Artifact, error) {
			got, e := os.ReadFile(filepath.Join(o.Target, "nested/README.md"))
			if e != nil || !bytes.Equal(got, src) || o.TargetKind != "repository-snapshot" || o.DiscoverConfig || len(c.Env) != 0 {
				t.Fatalf("unprotected target: %+v %v", o, e)
			}
			return runner.Artifact{Complete: true, Scanners: map[string]runner.ScannerResult{"trivy": {Raw: []byte(`{"SchemaVersion":2,"Results":[{"Target":"nested/README.md","Class":"secret"},{"Target":"example.yml","Class":"config"}]}`)}}}, nil
		})
	got, e := h.Start(context.Background(), s)
	if e != nil || got.Status != "completed" || got.Outcome != "clean" {
		t.Fatalf("%+v %v", got, e)
	}
}
