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

// Command triage serves the stand-ins of the end-to-end suite's triage specs, one per Deployment, over HTTPS with the
// suite's certificate: a scripted model that speaks the OpenAI API (--serve=model), a foreign agent that serves A2A and
// works a case through vexplain-mcp with the same scripts and no model (--serve=agent), an MCP server with a tool
// fetch that returns a canned advisory page (--serve=advisories), and an identity provider that signs a token for
// whoever the suite names (--serve=idp). No stand-in calls anything outside the cluster.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// serveModel is what --serve names for the scripted model.
const serveModel = "model"

func main() {
	serve := flag.String("serve", "", "What to serve: model, agent, advisories or idp.")
	address := flag.String("bind-address", ":8443", "The address to serve HTTPS on.")
	certFile := flag.String("tls-cert-file", "/etc/e2e/tls/tls.crt", "The serving certificate.")
	keyFile := flag.String("tls-private-key-file", "/etc/e2e/tls/tls.key", "The serving certificate's key.")
	scriptsName := flag.String("scripts", "e2e-triage-scripts", "The ConfigMap of the scripts, in the pod's namespace.")
	modelName := flag.String("model", "e2e-scripted", "The model that the scripted model serves.")
	tokenFile := flag.String("mcp-token-file", "/var/run/secrets/e2e/token", "The agent's token for vexplain-mcp.")
	bundleFile := flag.String("authority-bundle-file", "/etc/vexplain/ca/ca.crt",
		"The bundle of vexplain's authority, which checks vexplain-mcp's certificate.")
	flag.Parse()

	var handler http.Handler
	var err error
	switch *serve {
	case serveModel:
		handler, err = newModel(os.Getenv("API_KEY"), *modelName, scriptsOf(*scriptsName))
	case "agent":
		handler = newAgent(*tokenFile, *bundleFile, scriptsOf(*scriptsName))
	case "advisories":
		handler, err = newAdvisories(os.Getenv("AUTHORIZATION"))
	case "idp":
		handler, err = newIdP()
	default:
		err = fmt.Errorf("--serve %q is none of model, agent, advisories and idp", *serve)
	}
	if err == nil {
		mux := http.NewServeMux()
		mux.Handle("/", handler)
		mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
		server := &http.Server{Addr: *address, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		slog.Info("Serving", "what", *serve, "address", *address)
		err = server.ListenAndServeTLS(*certFile, *keyFile)
	}
	slog.Error("The stand-in stopped", "error", err)
	os.Exit(1)
}

// step is one step of a script: a tool call with its arguments, or a text. A step that waits for the gate is answered
// only once the suite has opened it.
type step struct {
	Tool        string         `json:"tool,omitempty"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	Text        string         `json:"text,omitempty"`
	WaitForGate bool           `json:"waitForGate,omitempty"`
}

// script is what the stand-ins answer a case with: the steps, in order, of the case whose first message holds every
// marker. Past its last step, a script repeats it.
type script struct {
	Markers []string `json:"markers"`
	Steps   []step   `json:"steps"`
}

// at returns the script's n-th step, from 0, and the last one past the end.
func (s script) at(n int) step { return s.Steps[min(n, len(s.Steps)-1)] }

// scriptsOf returns what reads the scripts now, from the ConfigMap name in the pod's namespace, as the suite last wrote
// them: a step of a spec waits for no kubelet to bring a changed volume.
func scriptsOf(name string) func(ctx context.Context) ([]script, error) {
	return func(ctx context.Context) ([]script, error) {
		config, err := rest.InClusterConfig()
		if err != nil {
			return nil, err
		}
		clientset, err := kubernetes.NewForConfig(config)
		if err != nil {
			return nil, err
		}
		cm, err := clientset.CoreV1().ConfigMaps(os.Getenv("POD_NAMESPACE")).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(cm.Data))
		for key := range cm.Data {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		scripts := make([]script, 0, len(keys))
		for _, key := range keys {
			var s script
			if err := json.Unmarshal([]byte(cm.Data[key]), &s); err != nil {
				return nil, fmt.Errorf("the script %s: %w", key, err)
			}
			if len(s.Markers) == 0 || len(s.Steps) == 0 {
				return nil, fmt.Errorf("the script %s has no marker or no step", key)
			}
			scripts = append(scripts, s)
		}
		return scripts, nil
	}
}

// errNoScript says that no script's markers are all in a case's first message.
var errNoScript = errors.New("no script's markers are all in the case's first message")

// pick returns the first script, by its key, whose markers are all in text.
func pick(scripts []script, text string) (script, error) {
	for _, s := range scripts {
		if !slices.ContainsFunc(s.Markers, func(m string) bool { return !strings.Contains(text, m) }) {
			return s, nil
		}
	}
	return script{}, errNoScript
}
