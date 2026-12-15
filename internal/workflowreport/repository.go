package workflowreport

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openclaw/clawscan/internal/runner"
)

const repositoryTarget = "repository-snapshot"

// NewRepositoryHost uses ClawScan's ordinary sandbox runner. The operator
// resolves a digest-pinned policy to its configured scanner registry; the
// report request never configures scanner commands, paths, or environment.
func NewRepositoryHost(root string, authorize func(context.Context, Scope, bool) error, resolve func(context.Context, Scope) (Ready, error), policies func([]byte) (runner.Options, error), interpret func(runner.Artifact) (Evidence, error)) Host {
	return repositoryHost(root, authorize, resolve, policies, interpret, runner.Run)
}

type scanRun func(runner.Options, runner.RunContext) (runner.Artifact, error)

func repositoryHost(root string, authorize func(context.Context, Scope, bool) error, resolve func(context.Context, Scope) (Ready, error), policies func([]byte) (runner.Options, error), interpret func(runner.Artifact) (Evidence, error), run scanRun) Host {
	h := Host{Root: root, Authorize: authorize, Resolve: resolve}
	if policies != nil && interpret != nil {
		h.Scan = func(ctx context.Context, approved Ready) (Evidence, error) {
			opts, err := policies(approved.Policy)
			if err != nil {
				return Evidence{}, err
			}
			image, sha, pinned := strings.Cut(opts.Sandbox.Image, "@sha256:")
			if len(opts.Scanners) == 0 || !pinned || image == "" || !digest.MatchString(sha) || opts.Sandbox.Mode != runner.SandboxModeDocker || len(opts.Sandbox.Env) != 0 || len(opts.Sandbox.Mounts) != 0 ||
				len(opts.ScannerResultPaths) != 0 || opts.Judge != nil || opts.Benchmark != nil || opts.ContextPath != "" ||
				len(opts.PluginScanners) != 0 {
				return Evidence{}, errors.New("unsupported or unisolated repository report policy")
			}
			dir, err := os.MkdirTemp(root, "snapshot-")
			if err != nil {
				return Evidence{}, err
			}
			defer os.RemoveAll(dir)
			if err = unpackRepository(dir, approved.Snapshot, approved.Scope.Commit); err != nil {
				return Evidence{}, err
			}
			opts.Target, opts.TargetKind, opts.OutputPath, opts.DiscoverConfig = dir, repositoryTarget, "", false
			opts.Sandbox.NoNetwork = true
			artifact, err := run(opts, runner.RunContext{Context: ctx, Env: map[string]string{}})
			if err != nil {
				return Evidence{}, err
			}
			evidence, err := interpret(artifact)
			evidence.Complete = artifact.Complete && evidence.Complete
			return evidence, err
		}
	}
	return h
}

func unpackRepository(dir string, raw []byte, commit string) error {
	if len(raw) > 64<<20 {
		return errors.New("snapshot size exceeds limit")
	}
	r := tar.NewReader(bytes.NewReader(raw))
	count := 0
	global := false
	seen := map[string]bool{}
	for {
		item, e := r.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return e
		}
		if item.Typeflag == tar.TypeXGlobalHeader {
			if global || count != 0 || len(item.PAXRecords) != 1 || item.PAXRecords["comment"] != commit || !object.MatchString(commit) {
				return errors.New("invalid Git archive commit header")
			}
			global = true
			continue
		}
		if len(item.PAXRecords) != 0 || item.Format != tar.FormatUSTAR {
			return errors.New("unsupported archive metadata")
		}
		count++
		n := strings.TrimSuffix(item.Name, "/")
		if count > 4096 || !fs.ValidPath(n) || n == "." || path.Clean(n) != n || seen[n] ||
			strings.Contains(n, "\\") || slices.Contains(strings.Split(n, "/"), ".git") {
			return errors.New("unsafe archive member")
		}
		seen[n] = true
		p := filepath.Join(dir, filepath.FromSlash(n))
		switch item.Typeflag {
		case tar.TypeDir:
			if e = os.MkdirAll(p, 0700); e != nil {
				return e
			}
		case tar.TypeReg:
			if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
				return e
			}
			f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
			if e != nil {
				return e
			}
			_, e = io.Copy(f, r)
			closeErr := f.Close()
			if e != nil {
				return e
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			return errors.New("snapshot contains non-regular archive data")
		}
	}
	if count == 0 {
		return errors.New("snapshot has no entries")
	}
	return nil
}

// InterpretTrivy summarizes observed Trivy evidence without inferring coverage.
func InterpretTrivy(artifact runner.Artifact) (Evidence, error) {
	result, ok := artifact.Scanners["trivy"]
	if !ok || len(result.Raw) == 0 {
		return Evidence{}, errors.New("missing Trivy report evidence")
	}
	observed, findings, err := trivyCoverage(result.Raw)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{ObservedDetectors: observed, Findings: findings, Complete: true, Raw: result.Raw}, nil
}

func trivyCoverage(raw []byte) ([]string, int, error) {
	var report struct {
		SchemaVersion int
		Results       []struct {
			Target, Class                               string
			Secrets, Misconfigurations, Vulnerabilities []json.RawMessage
		}
	}
	if e := json.Unmarshal(raw, &report); e != nil || report.SchemaVersion != 2 {
		return nil, 0, errors.New("invalid Trivy report")
	}
	var covered []string
	findings := 0
	for _, r := range report.Results {
		if r.Target == "" {
			continue
		}
		switch r.Class {
		case "secret":
			if !slices.Contains(covered, "secret") {
				covered = append(covered, "secret")
			}
		case "config":
			if !slices.Contains(covered, "misconfig") {
				covered = append(covered, "misconfig")
			}
		case "os-pkgs", "lang-pkgs":
			if !slices.Contains(covered, "vulnerability") {
				covered = append(covered, "vulnerability")
			}
		}
		findings += len(r.Secrets) + len(r.Misconfigurations) + len(r.Vulnerabilities)
	}
	slices.Sort(covered)
	return covered, findings, nil
}
