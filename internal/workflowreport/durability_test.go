package workflowreport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentStartDoesNotReplay(t *testing.T) {
	c := context.Background()
	b := []byte("fixture")
	commit := strings.Repeat("a", 40)
	s := Scope{"run", "local:repo", commit, commit, commit, hash(b), hash(b), "op"}
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h := Host{Root: privateTestDir(t), Authorize: func(context.Context, Scope, bool) error { return nil }, Resolve: func(context.Context, Scope) (Ready, error) { return Ready{s, b, b, []string{"secret"}}, nil }, Scan: func(context.Context, Ready) (Evidence, error) {
		first := false
		once.Do(func() { first = true; close(started) })
		if !first {
			t.Error("duplicate scanner execution")
			return Evidence{}, errors.New("unexpected replay")
		}
		<-release
		return Evidence{[]string{"secret"}, 0, true, []byte("{}")}, nil
	}}
	done := make(chan error, 1)
	go func() { _, e := h.Start(c, s); done <- e }()
	<-started
	for i := 0; i < 20; i++ {
		r, e := h.Start(c, s)
		if e != nil || r.Status != "running" {
			t.Errorf("concurrent read: %+v %v", r, e)
		}
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	r, e := h.Get(c, s)
	if e != nil || r.Status != "completed" {
		t.Fatalf("final read: %+v %v", r, e)
	}
}
func TestRejectSymlinkState(t *testing.T) {
	dir := privateTestDir(t)
	link := filepath.Join(privateTestDir(t), "state")
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	h := Host{Root: link}
	if h.validateRoot() == nil {
		t.Fatal("accepted symlink root")
	}
}
