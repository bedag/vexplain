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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
)

// model is the scripted model: an endpoint of the OpenAI API that lists one model and answers each chat completion
// with the next step of the script whose markers are all in the case's first messages, the step after as many as the
// request holds answers of the model. It takes a request only with its API key, keeps every request that it took, and
// holds a step that waits for the gate until the suite opens it. The suite reads the kept requests and opens the gate
// through the API server's service proxy, on /e2e/.
type model struct {
	key, name string
	scripts   func(ctx context.Context) ([]script, error)

	mu   sync.Mutex
	kept []json.RawMessage
	gate chan struct{}
	open sync.Once
}

func newModel(key, name string, scripts func(ctx context.Context) ([]script, error)) (http.Handler, error) {
	if key == "" {
		return nil, errors.New("the model has no API key: API_KEY is empty")
	}
	m := &model{key: key, name: name, scripts: scripts, gate: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /e2e/requests", m.requests)
	mux.HandleFunc("GET /e2e/release", func(http.ResponseWriter, *http.Request) { m.open.Do(func() { close(m.gate) }) })
	mux.HandleFunc("/", m.serve)
	return mux, nil
}

// requests answers with every request that the model took, in order, as a JSON list.
func (m *model) requests(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	kept := m.kept
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(kept)
}

// chat is what the model reads of a chat completion.
type chat struct {
	Messages []struct {
		Role    string  `json:"role"`
		Content *string `json:"content"`
	} `json:"messages"`
}

func (m *model) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.key {
		http.Error(w, "the API key is not valid", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models"):
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list",
			"data": []map[string]any{{"id": m.name, "object": serveModel}}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions"):
		m.complete(w, r)
	default:
		http.NotFound(w, r)
	}
}

// complete answers a chat completion with the step of its script.
func (m *model) complete(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var request chat
	if err != nil || json.Unmarshal(body, &request) != nil {
		http.Error(w, "the request is no chat completion", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.kept = append(m.kept, body)
	n := len(m.kept)
	m.mu.Unlock()

	// The case's first messages are those before the model's first answer: the system prompt and the case.
	var lead strings.Builder
	answers := 0
	for _, message := range request.Messages {
		if message.Role == "assistant" {
			answers++
		} else if answers == 0 && message.Content != nil {
			lead.WriteString(*message.Content)
		}
	}
	scripts, err := m.scripts(r.Context())
	if err != nil {
		slog.Error("Could not read the scripts", "error", err)
		http.Error(w, "the scripts can't be read", http.StatusServiceUnavailable)
		return
	}
	message := map[string]any{"role": "assistant", "content": nil}
	switch s, err := pick(scripts, lead.String()); {
	case err != nil:
		message["content"] = err.Error()
	default:
		next := s.at(answers)
		if next.WaitForGate {
			select {
			case <-m.gate:
			case <-r.Context().Done():
				return
			}
		}
		if next.Text != "" {
			message["content"] = next.Text
		}
		if next.Tool != "" {
			arguments, err := json.Marshal(next.Arguments)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			message["tool_calls"] = []map[string]any{{"id": fmt.Sprintf("call_%d", n), "type": "function",
				"function": map[string]any{"name": next.Tool, "arguments": string(arguments)}}}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"model":   m.name,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
	})
}
