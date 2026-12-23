/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// results has a result with a fix, one without a message, and a line that doesn't parse.
	results = "r1\tu1\t2099-01-01T00:00:00Z\tcontainer-cves\tImage/" + digest +
		"\tcluster-x\tDeployment\tns-x\tweb-x\tfail\t2099-01-01T00:00:00Z\t" +
		`{"packageID":"pkg-id-x","vulnerabilityID":"CVE-2099-0001"}` + "\n" +
		"r2\tu2\t2099-01-01T00:00:00Z\tcontainer-cves\tImage/" + digest +
		"\tcluster-x\tStatefulSet\tns-x\tdb-x\twarn\t2099-01-01T00:00:00Z\t" +
		`{"packageID":"pkg-id-x","vulnerabilityID":"CVE-2099-0001"}` + "\n" +
		"name\tuid\n"
	messages = "r1\tfail\t2099-01-01T00:00:00Z\tcluster-x\tfix-available\ta fix exists: update libx-x to 1.2.3\n"
)

func TestSeed(t *testing.T) {
	dir := t.TempDir()
	rp, mp := filepath.Join(dir, "r.tsv"), filepath.Join(dir, "m.tsv")
	if err := os.WriteFile(rp, []byte(results), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, []byte(messages), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, skipped, err := load(rp, mp)
	if err != nil || len(rows) != 2 || skipped != 1 {
		t.Fatalf("load = %d rows, %d skipped, %v; want 2, 1, nil", len(rows), skipped, err)
	}
	if rows[0].rule != "fix-available" || rows[1].rule != "" || rows[1].message != "" || rows[1].outcome != "warn" {
		t.Errorf("join: %+v, %+v", rows[0], rows[1])
	}

	salt = "test-salt"
	n := newNames(rows)
	got := n.result(rows[0], metav1.OwnerReference{Name: playbookName})
	b, _ := json.Marshal(got)
	for _, real := range []string{"cluster-x", "ns-x", "web-x", "db-x", "aaaaaaaa", "pkg-id-x", "libx-x"} {
		if strings.Contains(string(b), real) {
			t.Errorf("the Result still holds %q: %s", real, b)
		}
	}
	if !strings.Contains(string(b), "CVE-2099-0001") || !strings.Contains(string(b), "to 1.2.3") {
		t.Errorf("the vulnerability ID and the version must stay: %s", b)
	}
	if *got.Resource.Cluster != "cluster-a" || *got.Resource.Namespace != "team-001" || got.Resource.Name != "app-0001" {
		t.Errorf("resource = %+v; want cluster-a, team-001, app-0001 (Deployment sorts before StatefulSet)", got.Resource)
	}
	if got.Properties["vex.status"] != "affected" || got.Properties["urgency"] == "" {
		t.Errorf("properties = %v", got.Properties)
	}
	want := got.DerivedLabels()
	if len(got.Labels) != len(want) {
		t.Fatalf("labels = %v; want %v", got.Labels, want)
	}
	for k, v := range want {
		if got.Labels[k] != v {
			t.Errorf("label %s = %q; want %q", k, got.Labels[k], v)
		}
	}
}

func TestSaltRequired(t *testing.T) {
	err := run("unused.tsv", "", "", 1, 0, false, "")
	if err == nil || !strings.Contains(err.Error(), "-salt is required") {
		t.Errorf("run without a salt = %v; want the salt refused", err)
	}
}
