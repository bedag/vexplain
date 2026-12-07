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

package a2a

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	core "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
)

// Client hands cases to runners, and asks after their tasks.
type Client interface {
	// Send hands a case to the runner. It asks for an immediate answer and may still block until the agent is done.
	Send(ctx context.Context, to Target, handle, mcpURL string) (taskID, contextID string, err error)
	// Task returns the state of the runner's task.
	Task(ctx context.Context, to Target, taskID string) (State, error)
	// Cancel cancels the runner's task. A task that the runner doesn't know, or that has ended, needs nothing.
	Cancel(ctx context.Context, to Target, taskID string) error
}

// NewClient returns a client that authenticates with the token that token issues for a target's audience, and checks
// the certificate of a target that names no bundle against roots.
func NewClient(token func(ctx context.Context, audience string) (string, error), roots *x509.CertPool) Client {
	return &client{token: token, roots: roots}
}

type client struct {
	token func(ctx context.Context, audience string) (string, error)
	roots *x509.CertPool
}

var errRedirect = errors.New("the runner answered with a redirect, which the client doesn't follow")

// connect returns an A2A client of the target, and ctx with the token for the target's audience, which the transport
// sends as the Authorization header.
func (c *client) connect(ctx context.Context, to Target) (*a2aclient.Client, context.Context, error) {
	if endpoint, err := url.Parse(to.URL); err != nil || endpoint.Scheme != "https" {
		return nil, nil, fmt.Errorf("the runner's URL %q is no HTTPS URL, and a token travels to it", to.URL)
	}
	roots := c.roots
	if len(to.CABundle) > 0 {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(to.CABundle) {
			return nil, nil, errors.New("the runner's caBundle holds no certificate")
		}
	}
	token, err := c.token(ctx, to.Audience)
	if err != nil {
		return nil, nil, fmt.Errorf("issue a token for the audience %q: %w", to.Audience, err)
	}
	// A call is seldom, so a connection serves one request and is closed: nothing idles in a transport of its own.
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
	runner, err := a2aclient.NewFromEndpoints(ctx,
		[]*core.AgentInterface{core.NewAgentInterface(to.URL, core.TransportProtocolJSONRPC)},
		a2aclient.WithJSONRPCTransport(httpClient))
	if err != nil {
		return nil, nil, fmt.Errorf("make a client of the runner %s: %w", to.URL, err)
	}
	return runner, a2aclient.AttachServiceParams(ctx, a2aclient.ServiceParams{"Authorization": {"Bearer " + token}}), nil
}

func (c *client) Send(ctx context.Context, to Target, handle, mcpURL string) (string, string, error) {
	runner, ctx, err := c.connect(ctx, to)
	if err != nil {
		return "", "", err
	}
	message := core.NewMessage(core.MessageRoleUser, core.NewTextPart(Text(handle, mcpURL)),
		core.NewDataPart(Handout{Case: handle, MCPURL: mcpURL}))
	message.ContextID = handle
	result, err := runner.SendMessage(ctx, &core.SendMessageRequest{Message: message,
		Config: &core.SendMessageConfig{ReturnImmediately: true}})
	if err != nil {
		return "", "", fmt.Errorf("hand the case %s to the runner %s: %w", handle, to.URL, err)
	}
	switch r := result.(type) {
	case *core.Task:
		return string(r.ID), r.ContextID, nil
	case *core.Message:
		// The agent answered without a task, so there is none to ask after.
		return "", r.ContextID, nil
	}
	return "", "", fmt.Errorf("the runner %s answered the case %s with %T", to.URL, handle, result)
}

func (c *client) Task(ctx context.Context, to Target, taskID string) (State, error) {
	runner, ctx, err := c.connect(ctx, to)
	if err != nil {
		return "", err
	}
	task, err := runner.GetTask(ctx, &core.GetTaskRequest{ID: core.TaskID(taskID)})
	switch {
	case errors.Is(err, core.ErrTaskNotFound):
		return StateUnknown, nil
	case err != nil:
		return "", fmt.Errorf("ask the runner %s for the task %s: %w", to.URL, taskID, err)
	}
	switch task.Status.State {
	// A task that waits for input or authentication, which no one gives it, ends at the deadline of its case.
	case core.TaskStateSubmitted, core.TaskStateWorking, core.TaskStateInputRequired, core.TaskStateAuthRequired:
		return StateWorking, nil
	case core.TaskStateCompleted:
		return StateCompleted, nil
	case core.TaskStateFailed, core.TaskStateCanceled, core.TaskStateRejected:
		return StateFailed, nil
	}
	// An unspecified state, or one of a later version of A2A: the case is handed out again rather than waited for.
	return StateFailed, nil
}

func (c *client) Cancel(ctx context.Context, to Target, taskID string) error {
	runner, ctx, err := c.connect(ctx, to)
	if err != nil {
		return err
	}
	_, err = runner.CancelTask(ctx, &core.CancelTaskRequest{ID: core.TaskID(taskID)})
	if err != nil && !errors.Is(err, core.ErrTaskNotFound) && !errors.Is(err, core.ErrTaskNotCancelable) {
		return fmt.Errorf("cancel the task %s of the runner %s: %w", taskID, to.URL, err)
	}
	return nil
}
