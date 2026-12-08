// Public, disposable, read-only MCP protocol fixture. No external authority.
package main

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "sync/atomic"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
)

const modern = "2026-07-28"
const sdk = "028bb33f610e482a2effb03dc6e7cc5584638fc1"
type Args struct { Expected string `json:"expected"` }
type Page struct {
 Name string `json:"name"`
 Revision string `json:"revision"`
 Count int64 `json:"count"`
 TTL int `json:"ttl"`
 Scope string `json:"scope"`
}
type NotifyRow struct {
 Subscribed bool `json:"subscribed"`
 Ack bool `json:"ack"`
 Changed bool `json:"changed"`
 First Page `json:"first"`
 Second Page `json:"second"`
 Fresh Page `json:"fresh"`
}
type BindingRow struct {
 Guard bool `json:"guard"`
 Expected string `json:"expected"`
 Initial Page `json:"initial"`
 Current Page `json:"current"`
 Error bool `json:"error"`
 Witness string `json:"witness"`
 Attempts int64 `json:"attempts"`
 Reads int64 `json:"reads"`
}
type Report struct {
 SDK string `json:"sdk"`
 Protocol string `json:"protocol"`
 Notify []NotifyRow `json:"notify"`
 Binding []BindingRow `json:"binding"`
}
type Fixture struct { server *mcp.Server; lists,attempts,reads atomic.Int64 }
func check(ok bool,reason string){if !ok{panic(reason)}}
func fixture()*Fixture{
 f:=&Fixture{}
 f.server=mcp.NewServer(&mcp.Implementation{Name:"fixture",Version:"1"},&mcp.ServerOptions{
  PageSize:20,
  SetCacheable:func(_ context.Context,r mcp.Request,c *mcp.Cacheable){
   if _,ok:=r.(*mcp.ListToolsRequest);ok { f.lists.Add(1);c.TTLMs=60000;c.CacheScope="private" }
  },
 })
 return f
}
func (f *Fixture) set(rev string,guard bool){
 mcp.AddTool(f.server,&mcp.Tool{Name:"demo_read",Description:rev},func(_ context.Context,_ *mcp.CallToolRequest,a Args)(*mcp.CallToolResult,any,error){
  f.attempts.Add(1)
  if guard && a.Expected!=rev {
   return &mcp.CallToolResult{IsError:true,Content:[]mcp.Content{&mcp.TextContent{Text:"HOLD:"+rev}}},nil,nil
  }
  f.reads.Add(1)
  return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:"READ:"+rev}}},nil,nil
 })
}
func signal(c chan struct{}){select{case c<-struct{}{}:default:}}
func wait(ctx context.Context,c chan struct{},name string){
 select{case <-c:case <-ctx.Done():panic("missing "+name+": "+ctx.Err().Error())}
}
func (f *Fixture) connect(ctx context.Context,sub bool)(*mcp.ClientSession,chan struct{},chan struct{},func()){
 st,ct:=mcp.NewInMemoryTransports()
 ss,e:=f.server.Connect(ctx,st,nil);if e!=nil{panic(e)}
 ack,changed:=make(chan struct{},1),make(chan struct{},1)
 var opts *mcp.ClientOptions
 if sub {opts=&mcp.ClientOptions{ToolListChangedHandler:func(context.Context,*mcp.ToolListChangedRequest){signal(changed)}}}
 cli:=mcp.NewClient(&mcp.Implementation{Name:"client",Version:"1"},opts)
 if sub {
  cli.AddReceivingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{
   return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
    res,err:=next(ctx,method,req)
    if err==nil&&method=="notifications/subscriptions/acknowledged"{signal(ack)}
    return res,err
   }
  })
 }
 cs,e:=cli.Connect(ctx,ct,&mcp.ClientSessionOptions{ProtocolVersion:modern});if e!=nil{ss.Close();panic(e)}
 check(cs.InitializeResult().ProtocolVersion==modern,"protocol")
 caps:=cs.InitializeResult().Capabilities
 check(caps!=nil&&caps.Tools!=nil&&caps.Tools.ListChanged,"list-change capability")
 return cs,ack,changed,func(){cs.Close();ss.Close()}
}
func (f *Fixture) list(ctx context.Context,cs *mcp.ClientSession)Page{
 r,e:=cs.ListTools(ctx,&mcp.ListToolsParams{});if e!=nil{panic(e)}
 check(len(r.Tools)==1&&r.Tools[0].Name=="demo_read"&&r.NextCursor=="","catalog shape")
 return Page{r.Tools[0].Name,r.Tools[0].Description,f.lists.Load(),r.TTLMs,r.CacheScope}
}
func (f *Fixture) call(ctx context.Context,cs *mcp.ClientSession,expected string)(bool,string){
 r,e:=cs.CallTool(ctx,&mcp.CallToolParams{Name:"demo_read",Arguments:map[string]any{"expected":expected}});if e!=nil{panic(e)}
 check(len(r.Content)==1,"result content")
 t,ok:=r.Content[0].(*mcp.TextContent);check(ok,"result type")
 return r.IsError,t.Text
}
func notify(sub bool)NotifyRow{
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 f:=fixture();f.set("r1",false)
 cs,ack,changed,close1:=f.connect(ctx,sub);defer close1()
 row:=NotifyRow{Subscribed:sub}
 if sub{wait(ctx,ack,"subscription ack");row.Ack=true}
 row.First=f.list(ctx,cs)
 f.set("r2",false)
 if sub{wait(ctx,changed,"list-change callback");row.Changed=true}
 row.Second=f.list(ctx,cs)
 fresh,_,_,close2:=f.connect(ctx,false);defer close2()
 row.Fresh=f.list(ctx,fresh)
 check(f.attempts.Load()==0&&f.reads.Load()==0,"no invocation")
 return row
}
func binding(guard bool,expected string)BindingRow{
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 f:=fixture();f.set("r1",guard)
 cs,_,_,close1:=f.connect(ctx,false);defer close1()
 initial:=f.list(ctx,cs)
 f.set("r2",guard)
 fresh,_,_,close2:=f.connect(ctx,false);defer close2()
 current:=f.list(ctx,fresh)
 selected:=cs
 if expected=="r2"{selected=fresh}
 bad,witness:=f.call(ctx,selected,expected)
 return BindingRow{guard,expected,initial,current,bad,witness,f.attempts.Load(),f.reads.Load()}
}
func main(){
 check(len(os.Args)==2,"usage: screen <output>")
 r:=Report{SDK:sdk,Protocol:modern}
 for _,sub:=range []bool{false,true}{r.Notify=append(r.Notify,notify(sub))}
 r.Binding=append(r.Binding,binding(false,"r1"),binding(true,"r1"),binding(true,"r2"))
 b,e:=json.Marshal(r);if e!=nil{panic(e)}
 if e=os.WriteFile(os.Args[1],append(b,'\n'),0600);e!=nil{panic(e)}
 fmt.Println("R42_NATIVE=2 notification cases, 3 source-owned binding cases")
}
