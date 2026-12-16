// A Composer extension in Go: one driver, `echo`, served for manifests with
// `upstream: { echo: { greeting: ... } }`. Composer starts this binary and talks to it over
// the Unix socket in COMPOSER_PLUGIN_SOCKET.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"sync"

	pluginv1 "github.com/amodelaweb/composer/sdk/go/pluginv1"
	"google.golang.org/grpc"
)

type connection struct {
	greeting string
}

type server struct {
	pluginv1.UnimplementedExtensionServer
	mu    sync.Mutex
	next  int
	conns map[string]connection
}

func (s *server) Handshake(_ context.Context, req *pluginv1.HandshakeRequest) (*pluginv1.HandshakeResponse, error) {
	for _, v := range req.ProtocolVersions {
		if v == "v1" {
			return &pluginv1.HandshakeResponse{
				ProtocolVersion:  "v1",
				ExtensionId:      "example.echo",
				ExtensionVersion: "1.0.0",
				Drivers: []*pluginv1.DriverInfo{{
					Id:          "echo",
					ConfigKey:   "echo",
					Description: "Echoes text and adds integers",
				}},
			}, nil
		}
	}
	return nil, fmt.Errorf("no shared protocol version in %v", req.ProtocolVersions)
}

func (s *server) Connect(_ context.Context, req *pluginv1.ConnectRequest) (*pluginv1.ConnectResponse, error) {
	var config struct {
		Echo struct {
			Greeting string `json:"greeting"`
		} `json:"echo"`
	}
	if err := json.Unmarshal(req.ConfigJson, &config); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	s.mu.Lock()
	s.next++
	id := strconv.Itoa(s.next)
	s.conns[id] = connection{greeting: config.Echo.Greeting}
	s.mu.Unlock()
	return &pluginv1.ConnectResponse{
		ConnectionId: id,
		Tools: []*pluginv1.Tool{
			{
				Name:            "echo",
				Description:     "Returns the text with the configured greeting",
				InputSchemaJson: []byte(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
			},
			{
				Name:            "add",
				Description:     "Adds two 64-bit integers exactly",
				InputSchemaJson: []byte(`{"type":"object","properties":{"a":{"type":"integer"},"b":{"type":"integer"}},"required":["a","b"]}`),
			},
			{
				Name:            "crash",
				Description:     "Stops this extension, to show Composer restarts it",
				InputSchemaJson: []byte(`{"type":"object"}`),
			},
		},
	}, nil
}

func (s *server) Invoke(_ context.Context, req *pluginv1.InvokeRequest) (*pluginv1.InvokeResponse, error) {
	s.mu.Lock()
	conn, ok := s.conns[req.ConnectionId]
	s.mu.Unlock()
	if !ok {
		return failure(pluginv1.Error_KIND_TRANSPORT, "unknown connection "+req.ConnectionId), nil
	}
	switch req.Tool {
	case "echo":
		var args struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(req.ArgsJson, &args); err != nil {
			return failure(pluginv1.Error_KIND_UPSTREAM, err.Error()), nil
		}
		return result(map[string]string{"text": conn.greeting + " " + args.Text})
	case "add":
		var args struct {
			A int64 `json:"a"`
			B int64 `json:"b"`
		}
		if err := json.Unmarshal(req.ArgsJson, &args); err != nil {
			return failure(pluginv1.Error_KIND_UPSTREAM, err.Error()), nil
		}
		return result(map[string]int64{"sum": args.A + args.B})
	case "crash":
		os.Exit(3)
	}
	return failure(pluginv1.Error_KIND_UPSTREAM, "no tool "+req.Tool), nil
}

func (s *server) Close(_ context.Context, req *pluginv1.CloseRequest) (*pluginv1.CloseResponse, error) {
	s.mu.Lock()
	delete(s.conns, req.ConnectionId)
	s.mu.Unlock()
	return &pluginv1.CloseResponse{}, nil
}

func result(v any) (*pluginv1.InvokeResponse, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &pluginv1.InvokeResponse{Outcome: &pluginv1.InvokeResponse_ResultJson{ResultJson: b}}, nil
}

func failure(kind pluginv1.Error_Kind, msg string) *pluginv1.InvokeResponse {
	return &pluginv1.InvokeResponse{Outcome: &pluginv1.InvokeResponse_Error{Error: &pluginv1.Error{Kind: kind, Message: msg}}}
}

func main() {
	socket := os.Getenv("COMPOSER_PLUGIN_SOCKET")
	if socket == "" {
		log.Fatal("COMPOSER_PLUGIN_SOCKET is not set; Composer starts this program")
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer()
	pluginv1.RegisterExtensionServer(g, &server{conns: map[string]connection{}})
	log.Fatal(g.Serve(l))
}
