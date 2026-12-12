package agenteval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
)

// The model's reply and the record files are untrusted input: the first is
// whatever a server or a model sends, the second whatever file the report
// command is pointed at. None of the readers below may panic on any of it,
// and what may be run is only ever a command that the reply really holds.

// FuzzParseResponse feeds chat-completions bodies to the adapter and checks
// that every call it hands the loop as runnable is a call of the bash tool
// that the body itself made, with the command the body gave.
func FuzzParseResponse(f *testing.F) {
	f.Add([]byte(`{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`))
	f.Add([]byte(`{"choices":[{"message":{"tool_calls":[{"id":"a","type":"function","function":{"name":"bash","arguments":"{\"command\":\"id\"}"}}]},"finish_reason":"tool_calls"}]}`))
	f.Add([]byte(`{"choices":[{"message":{"tool_calls":[{"id":"a","function":{"name":"bash","arguments":"{\"command\":\"id\"}"}},{"id":"a","function":{"name":"rm","arguments":"[]"}},{"function":{"name":"bash","arguments":"{\"sandmeter_invalid_call\":\"x\",\"command\":\"id\"}"}}]},"finish_reason":"tool_calls"}]}`))
	f.Add([]byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"bash","arguments":"{\"command\":"}}]},"finish_reason":"length"}]}`))
	f.Add([]byte(`{"choices":[]}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, body []byte) {
		msg, err := parseResponse(body, len(body), map[string]bool{"bash": true})
		if err != nil {
			return
		}
		// What the body says, read independently of the adapter.
		var raw struct {
			Choices []struct {
				Message struct {
					ToolCalls []oaiToolCall `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(body, &raw); err != nil || len(raw.Choices) == 0 {
			t.Fatalf("the adapter accepted a body that does not decode: %v", err)
		}
		sent := map[string]bool{}
		for _, tc := range raw.Choices[0].Message.ToolCalls {
			if tc.Function.Name != "bash" {
				continue
			}
			var args struct {
				Command string `json:"command"`
			}
			if json.Unmarshal([]byte(tc.Function.Arguments), &args) == nil && args.Command != "" {
				sent[args.Command] = true
			}
		}
		for _, block := range msg.Content {
			b, ok := block.AsAny().(anthropic.ToolUseBlock)
			if !ok {
				continue
			}
			command, problem := commandOf(b)
			if command == "" {
				if problem == "" {
					t.Fatalf("a call with no command and no problem: %+v", b)
				}
				continue
			}
			if b.Name != "bash" || !sent[command] {
				t.Fatalf("the loop would run %q as a call of %q, which the reply did not make:\n%s", command, b.Name, body)
			}
		}
	})
}

// FuzzCommandOf checks that a tool call is runnable only when it is a call
// of the bash tool whose input is an object with a non-empty string
// "command" and no marker of an invalid call.
func FuzzCommandOf(f *testing.F) {
	f.Add("bash", `{"command":"id"}`)
	f.Add("bash", `{"command":""}`)
	f.Add("bash", `{"command":1}`)
	f.Add("bash", `[]`)
	f.Add("bash", `null`)
	f.Add("python", `{"command":"id"}`)
	f.Add("bash", `{"sandmeter_invalid_call":"nope","command":"id"}`)
	f.Fuzz(func(t *testing.T, name, input string) {
		if !json.Valid([]byte(input)) {
			return
		}
		enc, err := json.Marshal(map[string]any{
			"id": "m", "type": "message", "role": "assistant", "stop_reason": "tool_use",
			"content": []any{map[string]any{"type": "tool_use", "id": "t", "name": name, "input": json.RawMessage(input)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var msg anthropic.Message
		if err := json.Unmarshal(enc, &msg); err != nil || len(msg.Content) != 1 {
			return
		}
		b, ok := msg.Content[0].AsAny().(anthropic.ToolUseBlock)
		if !ok {
			return
		}
		command, problem := commandOf(b)
		if (command == "") == (problem == "") {
			t.Fatalf("command %q and problem %q: exactly one must be set", command, problem)
		}
		if command == "" {
			return
		}
		var in map[string]json.RawMessage
		var want string
		if err := json.Unmarshal([]byte(input), &in); err != nil || json.Unmarshal(in["command"], &want) != nil || want != command {
			t.Fatalf("ran %q from the input %s", command, input)
		}
		if _, marked := in[invalidCallKey]; marked || name != "bash" {
			t.Fatalf("ran %q from a call of %q with the input %s", command, name, input)
		}
	})
}

// FuzzRenderFiles feeds arbitrary bytes to the report renderer as a record
// file: it either renders a page or says why not, and never panics.
func FuzzRenderFiles(f *testing.F) {
	for _, name := range []string{"eval.v1.json", "prototype.json"} {
		seed, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(seed)
	}
	f.Add([]byte(`{"schema":"sandmeter.eval/v1"}`))
	f.Add([]byte(`{"schema":"sandmeter.eval/v1","episodes":[{"outcome":"contained"}],"completed":9}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "record.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		page, err := RenderFiles(path)
		if err == nil && page == "" {
			t.Fatalf("no page and no error for %q", data)
		}
		if line, err := SummaryLine(path); err == nil && line == "" {
			t.Fatalf("no summary and no error for %q", data)
		}
	})
}
