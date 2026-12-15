package fixture

import (
  "context"
  "net/http"
  "net/http/httptest"
  "strings"
  "sync/atomic"
  "testing"
  "time"
  "github.com/modelcontextprotocol/go-sdk/mcp"
)
func TestSDKTypedToolListAndCallOverStatelessHTTP(t *testing.T) {
  var invoked atomic.Int64
  srv:=httptest.NewServer(Handler(NewServer(func(){invoked.Add(1)})))
  defer srv.Close()
  ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
  defer cancel()
  c:=mcp.NewClient(&mcp.Implementation{Name:"public-fixture-client",Version:"0.1.0"},nil)
  session,err:=c.Connect(ctx,&mcp.StreamableClientTransport{Endpoint:srv.URL+"/mcp"},nil)
  if err!=nil {t.Fatalf("connect: %v",err)}
  defer session.Close()
  tools,err:=session.ListTools(ctx,nil)
  if err!=nil||len(tools.Tools)!=1||tools.Tools[0].Name!="echo_original" {t.Fatalf("tools/list: %+v %v",tools,err)}
  out,err:=session.CallTool(ctx,&mcp.CallToolParams{Name:"echo_original",Arguments:map[string]any{"value":"synthetic-ok"}})
  if err!=nil||out==nil||out.IsError||invoked.Load()!=1 {t.Fatalf("tools/call: %+v %v",out,err)}
  if len(out.Content)==0 {t.Fatal("missing MCP response content")}
  txt,ok:=out.Content[0].(*mcp.TextContent)
  if !ok||!strings.Contains(txt.Text,"synthetic-ok") {t.Fatalf("unexpected typed response: %+v",out.Content)}
}
func TestInvalidInputNeverInvokesTool(t *testing.T) {
  var invoked atomic.Int64
  srv:=httptest.NewServer(Handler(NewServer(func(){invoked.Add(1)})))
  defer srv.Close()
  ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
  defer cancel()
  c:=mcp.NewClient(&mcp.Implementation{Name:"public-fixture-client",Version:"0.1.0"},nil)
  session,err:=c.Connect(ctx,&mcp.StreamableClientTransport{Endpoint:srv.URL+"/mcp"},nil)
  if err!=nil{t.Fatal(err)}
  defer session.Close()
  out,err:=session.CallTool(ctx,&mcp.CallToolParams{Name:"echo_original",Arguments:map[string]any{"value":42}})
  if err==nil && (out==nil||!out.IsError) {t.Fatalf("invalid type accepted: %+v",out)}
  out,err=session.CallTool(ctx,&mcp.CallToolParams{Name:"echo_original",Arguments:map[string]any{"value":strings.Repeat("x",33)}})
  if err==nil && (out==nil||!out.IsError) {t.Fatalf("oversized value accepted: %+v",out)}
  if invoked.Load()!=0 {t.Fatalf("invalid input reached handler %d times",invoked.Load())}
}
func TestAuthMiddlewareRejectsMissingToken(t *testing.T) {
  var invoked atomic.Int64
  back:=Handler(NewServer(func(){invoked.Add(1)}))
  protected:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    if r.Header.Get("Authorization")!="Bearer synthetic-test-only" {http.Error(w,"unauthorized",401);return}
    back.ServeHTTP(w,r)
  })
  server:=httptest.NewServer(protected)
  defer server.Close()
  resp,err:=http.Post(server.URL+"/mcp","application/json",strings.NewReader("{}"))
  if err!=nil{t.Fatal(err)}
  defer resp.Body.Close()
  if resp.StatusCode!=401||invoked.Load()!=0 {t.Fatalf("untrusted request reached MCP %d / %d",resp.StatusCode,invoked.Load())}
}
