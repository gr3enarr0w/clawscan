package workflowreport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

type Scope struct {
	RunID          string `json:"runId"`
	RepositoryID   string `json:"repositoryId"`
	BaseCommit     string `json:"baseCommit"`
	Commit         string `json:"commit"`
	GitTree        string `json:"gitTree"`
	SnapshotSHA256 string `json:"snapshotSha256"`
	PolicySHA256   string `json:"policySha256"`
	OperationID    string `json:"operationId"`
}
type Ready struct {
	Scope             Scope
	Snapshot          []byte
	Policy            []byte
	RequiredDetectors []string
}
type Evidence struct {
	ObservedDetectors []string
	Findings          int
	Complete          bool
	Raw               []byte
}
type Receipt struct {
	Scope
	AppID        string `json:"appId"`
	AppJobID     string `json:"appJobId"`
	Status       string `json:"status"`
	Outcome      string `json:"outcome,omitempty"`
	EvidenceRef  string `json:"evidenceRef,omitempty"`
	ReportSHA256 string `json:"reportSha256,omitempty"`
}
type Host struct {
	Root string
	// Callbacks are host-owned and bound to the authenticated request, not RPC inputs.
	// Authorize is a non-consuming check. Production scanner launch must claim
	// the one-time approval immediately before execution.
	Authorize func(context.Context, Scope, bool) error
	Resolve   func(context.Context, Scope) (Ready, error)
	Scan      func(context.Context, Ready) (Evidence, error)
}

var id = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
var repo = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[a-zA-Z0-9_.:/-]{1,200}$`)
var object = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func valid(s Scope) bool {
	return id.MatchString(s.RunID) && repo.MatchString(s.RepositoryID) && id.MatchString(s.OperationID) && object.MatchString(s.BaseCommit) && object.MatchString(s.Commit) && object.MatchString(s.GitTree) && digest.MatchString(s.SnapshotSHA256) && digest.MatchString(s.PolicySHA256)
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (h Host) path(s Scope) string {
	return filepath.Join(h.Root, hash([]byte(s.RunID+"\x00"+s.OperationID))+".json")
}
func (h Host) read(s Scope) (Receipt, error) {
	var r Receipt
	b, e := os.ReadFile(h.path(s))
	if e != nil {
		return r, e
	}
	if e = json.Unmarshal(b, &r); e != nil {
		return r, e
	}
	if r.Scope != s {
		return Receipt{}, errors.New("report operation conflicts with an existing scope")
	}
	return r, nil
}
func (h Host) Get(c context.Context, s Scope) (Receipt, error) {
	if !valid(s) || h.Authorize == nil || h.Root == "" {
		return Receipt{}, errors.New("report authority unavailable")
	}
	if e := h.validateRoot(); e != nil {
		return Receipt{}, e
	}
	if e := h.Authorize(c, s, false); e != nil {
		return Receipt{}, e
	}
	return h.read(s)
}
func (h Host) Start(c context.Context, s Scope) (Receipt, error) {
	if !valid(s) || h.Authorize == nil || h.Resolve == nil || h.Scan == nil || h.Root == "" {
		return Receipt{}, errors.New("report authority unavailable")
	}
	if e := h.validateRoot(); e != nil {
		return Receipt{}, e
	}
	if e := h.Authorize(c, s, true); e != nil {
		return Receipt{}, e
	}
	if previous, e := h.read(s); e == nil || !os.IsNotExist(e) {
		return previous, e
	}
	a, e := h.Resolve(c, s)
	if e != nil {
		return Receipt{}, e
	}
	if a.Scope != s || hash(a.Snapshot) != s.SnapshotSHA256 || hash(a.Policy) != s.PolicySHA256 || len(a.RequiredDetectors) == 0 {
		return Receipt{}, errors.New("snapshot, policy or detector requirements do not match approved scope")
	}
	seen := map[string]bool{}
	for _, v := range a.RequiredDetectors {
		if !id.MatchString(v) || seen[v] {
			return Receipt{}, errors.New("invalid detector requirements")
		}
		seen[v] = true
	}
	// An exclusive durable claim prevents a second launch, including after restart.
	job := filepath.Base(h.path(s))
	r := Receipt{Scope: s, AppID: "clawscan", AppJobID: job[:len(job)-5], Status: "running"}
	// Publish a complete, fsynced record, atomically and without overwriting.
	pending, e := h.writeReceipt(r)
	if e != nil {
		return Receipt{}, e
	}
	defer os.Remove(pending)
	if e = os.Link(pending, h.path(s)); os.IsExist(e) {
		return h.read(s)
	}
	if e != nil {
		return Receipt{}, e
	}
	if e = h.syncRoot(); e != nil {
		return Receipt{}, e
	}
	if e = h.Authorize(c, s, true); e != nil {
		r.Status = "failed"
		return r, h.save(s, r)
	}
	v, e := h.Scan(c, a)
	r.Status = "failed"
	if e == nil && v.Findings >= 0 && len(v.Raw) > 0 {
		r.Status = "incomplete"
		if v.Complete {
			complete := true
			for _, k := range a.RequiredDetectors {
				complete = complete && slices.Contains(v.ObservedDetectors, k)
			}
			if complete {
				r.Status = "completed"
				r.Outcome = "clean"
				if v.Findings > 0 {
					r.Outcome = "findings"
				}
			}
		}
		if e = h.Authorize(c, s, false); e != nil {
			r.Status = "failed"
			r.Outcome = ""
			return r, h.save(s, r)
		}
		r.ReportSHA256 = hash(v.Raw)
		r.EvidenceRef = "clawscan:" + r.AppJobID
		if e = os.WriteFile(filepath.Join(h.Root, r.AppJobID+".evidence"), v.Raw, 0600); e != nil {
			return Receipt{}, fmt.Errorf("protect report evidence: %w", e)
		}
	}
	return r, h.save(s, r)
}
func (h Host) writeReceipt(r Receipt) (string, error) {
	f, e := os.CreateTemp(h.Root, ".report-")
	if e != nil {
		return "", e
	}
	e = json.NewEncoder(f).Encode(r)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(f.Name())
		return "", e
	}
	return f.Name(), nil
}
func (h Host) syncRoot() error {
	d, e := os.Open(h.Root)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (h Host) save(s Scope, r Receipt) error {
	p, e := h.writeReceipt(r)
	if e != nil {
		return e
	}
	defer os.Remove(p)
	if e = os.Rename(p, h.path(s)); e != nil {
		return e
	}
	return h.syncRoot()
}
func (h Host) validateRoot() error {
	// Bootstrap must provision this private app state, including its parent
	// directories/mount. Request data can never select any layer of that path.
	abs, e := filepath.Abs(h.Root)
	if e != nil || abs != h.Root {
		return errors.New("invalid report state directory")
	}
	real, e := filepath.EvalSymlinks(h.Root)
	if e != nil || real != h.Root {
		return errors.New("report state must use a canonical private directory")
	}
	fi, e := os.Lstat(h.Root)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return errors.New("report state must use a canonical private directory")
	}
	return nil
}
