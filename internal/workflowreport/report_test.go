package workflowreport

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestApprovedSnapshotAndReceipt(t *testing.T) {
	c := context.Background()
	commits := strings.Repeat("a", 40)
	a := []byte("approved fixture archive")
	p := []byte("trusted scanner policy")
	s := Scope{"run", "local:repo", commits, commits, commits, hash(a), hash(p), "op"}
	count := 0
	h := Host{Root: privateTestDir(t), Authorize: func(context.Context, Scope, bool) error { return nil },
		Resolve: func(context.Context, Scope) (Ready, error) {
			return Ready{s, a, p, []string{"secret", "misconfig"}}, nil
		},
		Scan: func(context.Context, Ready) (Evidence, error) {
			count++
			return Evidence{[]string{"secret"}, 1, true, []byte(`{"fixture":true}`)}, nil
		}}
	got, e := h.Start(c, s)
	if e != nil || got.Status != "incomplete" || got.Outcome != "" || got.ReportSHA256 == "" {
		t.Fatalf("%+v %v", got, e)
	}
	next, e := h.Start(c, s)
	if e != nil || next != got || count != 1 {
		t.Fatalf("duplicate launch or different receipt: %v %v", next, e)
	}
	changed := s
	changed.Commit = strings.Repeat("b", 40)
	if _, e = h.Start(c, changed); e == nil {
		t.Fatal("accepted conflicting commit")
	}
	h.Authorize = func(context.Context, Scope, bool) error { return errors.New("not owner") }
	if _, e = h.Get(c, s); e == nil {
		t.Fatal("exposed unauthorized report")
	}
	h.Authorize = func(context.Context, Scope, bool) error { return nil }
	changed.OperationID = "new"
	if _, e = h.Start(c, changed); e == nil || count != 1 {
		t.Fatal("accepted wrong resolver identity")
	}
}
func TestCompletedFindingsDistinctFromClean(t *testing.T) {
	for _, findings := range []int{0, 1} {
		b := []byte("fixture")
		s := Scope{"run", "local:repo", strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), hash(b), hash(b), "op"}
		h := Host{Root: privateTestDir(t), Authorize: func(context.Context, Scope, bool) error { return nil }, Resolve: func(context.Context, Scope) (Ready, error) { return Ready{s, b, b, []string{"secret"}}, nil }, Scan: func(context.Context, Ready) (Evidence, error) {
			return Evidence{[]string{"secret"}, findings, true, []byte("{}")}, nil
		}}
		r, e := h.Start(context.Background(), s)
		expected := "clean"
		if findings > 0 {
			expected = "findings"
		}
		if e != nil || r.Status != "completed" || r.Outcome != expected {
			t.Fatalf("%+v %v", r, e)
		}
	}
}
