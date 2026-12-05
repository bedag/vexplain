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

// Command vexplain-conformance runs the conformance suite against a collector at an address, so that a collector in
// any language can be checked. It prints each check as PASS or FAIL with its name and what is wrong, and exits 1
// when one failed, and 2 when it can't run.
//
//	vexplain-conformance -address collector.example:9443 -tls-dir /run/vexplain/tls \
//	    -settings settings.json -invalid-settings invalid.json -invocations invocations.json
//
// -tls-dir holds tls.crt, tls.key and ca.crt, as a collector's own directory does: the command presents the
// certificate to the collector, and trusts the authority. -insecure calls the collector without TLS instead.
// -settings and -invalid-settings are files of JSON. -invocations is a file of JSON too, a list of
// {"operation", "subject", "inputs"}, whose subjects and inputs are written as the collector API's messages
// ObjectReference and Record are in protobuf's JSON mapping.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/conformance"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

// The exit codes: a failed check is 1, and a command that can't run is 2.
const (
	exitFailed = 1
	exitUsage  = 2
)

// run runs the command with its arguments, writes what it reports to out, and returns the exit code.
func run(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("vexplain-conformance", flag.ContinueOnError)
	flags.SetOutput(out)
	address := flags.String("address", "", "the address of the collector, host:port")
	tlsDir := flags.String("tls-dir", "", "the directory of tls.crt, tls.key and ca.crt")
	plain := flags.Bool("insecure", false, "call the collector without TLS")
	settings := flags.String("settings", "", "a file of valid settings, as JSON")
	invalid := flags.String("invalid-settings", "", "a file of settings that the collector must refuse, as JSON")
	invocations := flags.String("invocations", "", "a file of the operations to call, as JSON")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	target, err := targetOf(*address, *tlsDir, *plain, *settings, *invalid, *invocations)
	if err != nil {
		_, _ = fmt.Fprintln(out, "vexplain-conformance:", err)
		return exitUsage
	}

	r := &reporter{out: out, failed: new(bool)}
	conformance.RunWith(r, target)
	if *r.failed {
		return exitFailed
	}
	return 0
}

// targetOf makes the Target of what the flags say, or says what is wrong with them.
func targetOf(address, tlsDir string, plain bool, settings, invalid, invocations string) (conformance.Target, error) {
	var target conformance.Target
	creds := insecure.NewCredentials()
	switch {
	case address == "":
		return target, errors.New("-address says where the collector is")
	case plain == (tlsDir != ""):
		return target, errors.New("give -tls-dir or -insecure, and not both")
	case !plain:
		var err error
		if creds, err = clientCredentials(tlsDir); err != nil {
			return target, err
		}
	}
	target.Dial = func(context.Context) (*grpc.ClientConn, error) {
		return grpc.NewClient(address, grpc.WithTransportCredentials(creds))
	}
	for file, into := range map[string]*json.RawMessage{settings: &target.Settings, invalid: &target.InvalidSettings} {
		if file == "" {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return target, err
		}
		*into = data
	}
	if invocations != "" {
		var err error
		if target.Invocations, err = readInvocations(invocations); err != nil {
			return target, err
		}
	}
	return target, nil
}

// clientCredentials loads the files of a collector's TLS directory as a client: the certificate that the
// collector requires, and the authority that signed the collector's own.
func clientCredentials(dir string) (credentials.TransportCredentials, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("-tls-dir: %w", err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("-tls-dir: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("-tls-dir: ca.crt holds no certificate")
	}
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pool,
	}), nil
}

// readInvocations reads a file of invocations, whose subjects and inputs are in protobuf's JSON mapping.
func readInvocations(file string) ([]conformance.Invocation, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var entries []struct {
		Operation string            `json:"operation"`
		Subject   json.RawMessage   `json:"subject"`
		Inputs    []json.RawMessage `json:"inputs"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("-invocations: %w", err)
	}
	invocations := make([]conformance.Invocation, 0, len(entries))
	for i, entry := range entries {
		var subject collectorv1alpha2.ObjectReference
		if err := protojson.Unmarshal(entry.Subject, &subject); err != nil {
			return nil, fmt.Errorf("-invocations: the subject of entry %d: %w", i, err)
		}
		inv := conformance.Invocation{Operation: entry.Operation, Subject: collector.Ref{
			Cluster: subject.GetCluster(), Group: subject.GetGroup(), Kind: subject.GetKind(),
			Namespace: subject.GetNamespace(), Name: subject.GetName(),
		}}
		for n, raw := range entry.Inputs {
			var p collectorv1alpha2.Record
			if err := protojson.Unmarshal(raw, &p); err != nil {
				return nil, fmt.Errorf("-invocations: input %d of entry %d: %w", n, i, err)
			}
			in, err := collector.InputOf(&p)
			if err != nil {
				return nil, fmt.Errorf("-invocations: input %d of entry %d: %w", n, i, err)
			}
			inv.Inputs = append(inv.Inputs, in)
		}
		invocations = append(invocations, inv)
	}
	return invocations, nil
}

// stop is what a failed Fatalf panics with, which Run recovers: it ends the check, as testing.T's does.
type stop struct{}

// reporter is a conformance.Reporter that prints each check that has no checks of its own as PASS or FAIL with its
// name, and remembers whether any failed.
type reporter struct {
	out      io.Writer
	path     string
	failed   *bool // shared by every reporter of a run
	bad      bool  // this check, or one of its own, failed
	children int
	problems []string
}

func (r *reporter) Helper() {}

func (r *reporter) Errorf(format string, args ...any) {
	r.bad, *r.failed = true, true
	r.problems = append(r.problems, fmt.Sprintf(format, args...))
}

func (r *reporter) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(stop{})
}

func (r *reporter) Run(name string, f func(conformance.Reporter)) bool {
	child := &reporter{out: r.out, path: path.Join(r.path, name), failed: r.failed}
	r.children++
	func() {
		defer func() {
			if v := recover(); v != nil && v != (stop{}) {
				panic(v)
			}
		}()
		f(child)
	}()
	switch {
	case child.children > 0:
	case child.bad:
		_, _ = fmt.Fprintf(r.out, "FAIL %s: %s\n", child.path, strings.Join(child.problems, "; "))
	default:
		_, _ = fmt.Fprintf(r.out, "PASS %s\n", child.path)
	}
	r.bad = r.bad || child.bad
	return !child.bad
}
