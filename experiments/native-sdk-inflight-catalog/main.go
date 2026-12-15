// Public synthetic native discovery-only scheduling fixture.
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
const modern="2026-07-28"
const sdk="028bb33f610e482a2effb03dc6e7cc5584638fc1"
type Args struct{ Query string `json:"query"` }
type Page struct{
 Revision string `json:"revision"`
 Count int64 `json:"count"`
 TTL int `json:"ttl"`
}
type Row struct{
 TTL int `json:"ttl"`
 Crossing bool `json:"crossing"`
 Ack bool `json:"ack"`
 EpochStart int64 `json:"epoch_start"`
 EpochReturn int64 `json:"epoch_return"`
 EpochAfter int64 `json:"epoch_after"`
 HeldRevision string `json:"held_revision"`
 First Page `json:"first"`
 Second Page `json:"second"`
 Fresh Page `json:"fresh"`
 Calls int64 `json:"calls"`
}
type Report struct{ SDK string `json:"sdk"`; Protocol string `json:"protocol"`; Rows []Row `json:"rows"` }
type Fixture struct{ server *mcp.Server; lists,calls atomic.Int64 }
func check(ok bool,reason string){if !ok{panic(reason)}}
func signal(c chan struct{}){select{case c<-struct{}{}:default:}}
func wait(ctx context.Context,c chan struct{},name string){select{case <-c:case <-ctx.Done():panic("missing "+name)}}
func fixture(ttl int)*Fixture{
 f:=&Fixture{}
 f.server=mcp.NewServer(&mcp.Implementation{Name:"fixture",Version:"1"},&mcp.ServerOptions{
 PageSize:20,SetCacheable:func(_ context.Context,r mcp.Request,c *mcp.Cacheable){if _,ok:=r.(*mcp.ListToolsRequest);ok{f.lists.Add(1);c.TTLMs=ttl;c.CacheScope="private"}},
 })
 return f
}
func(f *Fixture)set(rev string){
 mcp.AddTool(f.server,&mcp.Tool{Name:"demo_read",Description:rev},func(_ context.Context,_ *mcp.CallToolRequest,_ Args)(*mcp.CallToolResult,any,error){
 f.calls.Add(1);return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:rev}}},nil,nil
 })
}
func(f *Fixture)connect(ctx context.Context,cli *mcp.Client)(*mcp.ClientSession,func()){
 st,ct:=mcp.NewInMemoryTransports();ss,e:=f.server.Connect(ctx,st,nil);if e!=nil{panic(e)}
 cs,e:=cli.Connect(ctx,ct,&mcp.ClientSessionOptions{ProtocolVersion:modern});if e!=nil{ss.Close();panic(e)}
 check(cs.InitializeResult().ProtocolVersion==modern,"protocol")
 return cs,func(){cs.Close();ss.Close()}
}
func(f *Fixture)list(ctx context.Context,cs *mcp.ClientSession)Page{
 r,e:=cs.ListTools(ctx,&mcp.ListToolsParams{});if e!=nil{panic(e)}
 check(len(r.Tools)==1&&r.Tools[0].Name=="demo_read"&&r.NextCursor==""&&r.CacheScope=="private","list shape")
 return Page{r.Tools[0].Description,f.lists.Load(),r.TTLMs}
}
type Return struct{ page Page; epoch int64 }
func run(ttl int,crossing bool)Row{
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 f:=fixture(ttl);f.set("r1")
 var epoch atomic.Int64
 var intercepted atomic.Bool
 ack,changed,release:=make(chan struct{},1),make(chan struct{},1),make(chan struct{})
 held:=make(chan string,1);done:=make(chan Return,1)
 cli:=mcp.NewClient(&mcp.Implementation{Name:"client",Version:"1"},&mcp.ClientOptions{
 ToolListChangedHandler:func(context.Context,*mcp.ToolListChangedRequest){epoch.Add(1);signal(changed)},
 })
 cli.AddReceivingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
 res,err:=next(ctx,method,req);if err==nil&&method=="notifications/subscriptions/acknowledged"{signal(ack)};return res,err
 }})
 // The RPC has completed at next; the caller's ListTools has not yet inserted it.
 cli.AddSendingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
 res,err:=next(ctx,method,req)
 if err==nil&&method=="tools/list"&&intercepted.CompareAndSwap(false,true){
  r,ok:=res.(*mcp.ListToolsResult);check(ok&&len(r.Tools)==1,"actual RPC result")
  held<-r.Tools[0].Description
  select{case <-release:case <-ctx.Done():return nil,ctx.Err()}
 }
 return res,err
 }})
 cs,close1:=f.connect(ctx,cli);defer close1()
 wait(ctx,ack,"subscription ack")
 row:=Row{TTL:ttl,Crossing:crossing,Ack:true,EpochStart:epoch.Load()}
 go func(){p:=f.list(ctx,cs);done<-Return{p,epoch.Load()}}()
 select{case row.HeldRevision=<-held:case <-ctx.Done():panic("missing held native result")}
 finish:=func(){select{case x:=<-done:row.First=x.page;row.EpochReturn=x.epoch;case <-ctx.Done():panic("missing list completion")}}
 if crossing{
  f.set("r2");wait(ctx,changed,"post-mutation notification");close(release);finish()
 }else{
  close(release);finish();f.set("r2");wait(ctx,changed,"post-mutation notification")
 }
 row.EpochAfter=epoch.Load()
 row.Second=f.list(ctx,cs)
 fresh,close2:=f.connect(ctx,mcp.NewClient(&mcp.Implementation{Name:"fresh",Version:"1"},nil));defer close2()
 row.Fresh=f.list(ctx,fresh)
 row.Calls=f.calls.Load()
 return row
}
func main(){
 check(len(os.Args)==2,"usage: screen <output>")
 r:=Report{SDK:sdk,Protocol:modern}
 for _,ttl:=range []int{0,60000}{for _,cross:=range []bool{false,true}{r.Rows=append(r.Rows,run(ttl,cross))}}
 b,e:=json.Marshal(r);if e!=nil{panic(e)}
 if e=os.WriteFile(os.Args[1],append(b,'\n'),0600);e!=nil{panic(e)}
 fmt.Println("R43_NATIVE=4 native scheduling cases")
}
