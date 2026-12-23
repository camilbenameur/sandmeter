package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// blockingService starts and runs nothing until the call is cancelled.
type blockingService struct {
	fakeService
	blockStart bool
	entered    chan struct{}
	release    chan struct{}
}

func (b *blockingService) block(ctx context.Context) error {
	close(b.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.release:
		return nil
	}
}

func (b *blockingService) Start(ctx context.Context, req StartRequest) (Session, error) {
	if b.blockStart {
		return Session{}, b.block(ctx)
	}
	return b.fakeService.Start(ctx, req)
}

func (b *blockingService) Run(ctx context.Context, _ string, _ []string) (RunResult, error) {
	return RunResult{}, b.block(ctx)
}

// A server told to end cancels the calls that are running: it does not wait
// for a command, or for an image to be pulled.
func TestServeCancelsRunningCallsWhenItEnds(t *testing.T) {
	for name, c := range map[string]struct {
		tool       string
		args       map[string]any
		blockStart bool
	}{
		"run":   {tool: "run", args: map[string]any{"argv": []string{"sleep", "600"}}},
		"start": {tool: "start", args: map[string]any{}, blockStart: true},
	} {
		t.Run(name, func(t *testing.T) {
			svc := &blockingService{blockStart: c.blockStart, entered: make(chan struct{}), release: make(chan struct{})}
			ctx, end := context.WithCancel(context.Background())
			defer end()
			ct, st := mcp.NewInMemoryTransports()
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = serve(ctx, svc, "test", st)
			}()
			cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(context.Background(), ct, nil)
			if err != nil {
				t.Fatal(err)
			}
			called := make(chan struct{})
			go func() {
				defer close(called)
				_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: c.tool, Arguments: c.args})
			}()
			t.Cleanup(func() {
				close(svc.release)
				<-served
				_ = cs.Close()
				<-called
			})
			<-svc.entered
			end()
			select {
			case <-served:
			case <-time.After(20 * time.Second):
				t.Fatal("the server is still waiting for the call")
			}
		})
	}
}
