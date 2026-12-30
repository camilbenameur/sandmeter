package mcpserver

import (
	"bufio"
	"context"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// slowService runs a command that ends only when its context does.
type slowService struct {
	fakeService
	entered, cancelled chan struct{}
	release            chan struct{}
}

func (s *slowService) Run(ctx context.Context, _ string, _ []string) (RunResult, error) {
	close(s.entered)
	select {
	case <-ctx.Done():
		close(s.cancelled)
	case <-s.release:
	}
	return RunResult{}, nil
}

// A server told to end cancels the command in flight, over a transport that,
// like stdio, leaves the context of a call alone.
func TestEndOfServingCancelsTheRunInFlight(t *testing.T) {
	serverIn, clientOut := io.Pipe()
	clientIn, serverOut := io.Pipe()
	svc := &slowService{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	ctx, end := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, svc, "test", &mcp.IOTransport{Reader: serverIn, Writer: serverOut})
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.IOTransport{Reader: clientIn, Writer: clientOut}, nil)
	if err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{})
	go func() {
		defer close(called)
		_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{
			Name: "run", Arguments: RunInput{SessionID: "s1", Argv: []string{"sleep", "1000"}},
		})
	}()
	<-svc.entered
	end()
	select {
	case <-svc.cancelled:
	case <-time.After(5 * time.Second):
		t.Error("the run was not cancelled")
		close(svc.release)
	}
	<-served
	_ = cs.Close()
	<-called
}

// What docs/mcp.md says of bad text: the MCP library has rewritten it before
// argv reaches the service, so no check behind it can refuse it.
func TestBadTextOfACallReachesTheServiceRewritten(t *testing.T) {
	serverIn, clientOut := io.Pipe()
	clientIn, serverOut := io.Pipe()
	svc := &fakeService{}
	ctx, end := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, svc, "test", &mcp.IOTransport{Reader: serverIn, Writer: serverOut})
	}()
	replies := bufio.NewReader(clientIn)
	// The lines are written by hand: an encoder would not send these bytes.
	send := func(line string, answered bool) {
		if _, err := io.WriteString(clientOut, line+"\n"); err != nil {
			t.Fatal(err)
		}
		if answered {
			if _, err := replies.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
		}
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`, true)
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, false)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"session_id":"s","argv":["caf`+"\xe9"+`","a\ud800"]}}}`, true)
	end()
	_ = clientOut.Close()
	_ = clientIn.Close()
	<-served
	if want := []string{"run:s:caf\ufffd a\ufffd"}; !slices.Equal(svc.calls, want) {
		t.Errorf("the service was asked for %q, want %q", svc.calls, want)
	}
}
