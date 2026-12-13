// Original public-safe Go SDK API fixture: no private data, config, or credentials.
package fixture

import (
  "context"
  "errors"
  "net/http"
  "github.com/modelcontextprotocol/go-sdk/mcp"
)

type EchoArgs struct { Value string `json:"value"` }
type EchoResult struct { Value string `json:"value"` }

// This exact typed callback and HTTP handler surface is the API under test.
func NewServer(onCall func()) *mcp.Server {
  s:=mcp.NewServer(&mcp.Implementation{Name:"public-abi-probe",Version:"0.1.0"},nil)
  mcp.AddTool(s,&mcp.Tool{Name:"echo_original",Description:"Echo a bounded synthetic marker"},
    func(ctx context.Context, req *mcp.CallToolRequest, a EchoArgs)(*mcp.CallToolResult,EchoResult,error){
      if len(a.Value)==0||len(a.Value)>32 {return nil,EchoResult{},errors.New("invalid synthetic marker")}
      if onCall!=nil {onCall()}
      return nil,EchoResult{Value:a.Value},nil
    })
  return s
}
func Handler(s *mcp.Server) http.Handler {
  h:=mcp.NewStreamableHTTPHandler(func(*http.Request)*mcp.Server{return s},
    &mcp.StreamableHTTPOptions{Stateless:true,JSONResponse:true})
  mux:=http.NewServeMux()
  mux.Handle("/mcp",h)
  return mux
}
