package mcpserver

import (
	"context"
	"io"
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
