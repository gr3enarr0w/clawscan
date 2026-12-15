package workflowreport

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func TestArchiveCommitHeader(t *testing.T) {
	expected := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, comment string
		allow         bool
	}{
		{"canonical USTAR", "", true}, {"approved Git PAX comment", expected, true}, {"wrong Git PAX comment", strings.Repeat("b", 40), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			w := tar.NewWriter(&b)
			if tc.comment != "" {
				if e := w.WriteHeader(&tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": tc.comment}}); e != nil {
					t.Fatal(e)
				}
			}
			if e := w.WriteHeader(&tar.Header{Name: "README.md", Mode: 0644, Format: tar.FormatUSTAR}); e != nil {
				t.Fatal(e)
			}
			if e := w.Close(); e != nil {
				t.Fatal(e)
			}
			if e := unpackRepository(privateTestDir(t), b.Bytes(), expected); (e == nil) != tc.allow {
				t.Fatalf("allow=%v; error=%v", tc.allow, e)
			}
		})
	}
}
