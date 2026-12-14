package main
import("context";"io";"net/http";"strings";"testing")
type transport func(*http.Request)(*http.Response,error)
func(t transport)RoundTrip(r *http.Request)(*http.Response,error){return t(r)}
func TestFixedPublicRead(t *testing.T){
 calls:=0
 c:=&http.Client{Transport:transport(func(r *http.Request)(*http.Response,error){
  calls++
  if r.Method!="GET"||r.URL.String()!="https://api.github.com/repos/golang/go"||r.Header.Get("Authorization")!=""{t.Fatal("unexpected provider request")}
  return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(`{"id":23096959,"full_name":"golang/go","private":false,"visibility":"public","default_branch":"master","archived":false,"stargazers_count":10,"forks_count":2}`))},nil
 })}
 if _,e:=observe(context.Background(),c,"other/repo");e==nil||calls!=0{t.Fatal("outside scope")}
 o,e:=observe(context.Background(),c,"golang/go");if e!=nil||o.ID!=23096959||calls!=1{t.Fatalf("positive read failed: %v",e)}
}
func TestIdentityAndVisibilityDenial(t *testing.T){
 for _,body:=range []string{
 `{"id":123,"full_name":"golang/go","private":false,"visibility":"public","default_branch":"main","archived":false}`,
 `{"id":23096959,"full_name":"wrong/name","private":false,"visibility":"public","default_branch":"main","archived":false}`,
 `{"id":23096959,"full_name":"golang/go","private":true,"visibility":"private","default_branch":"main","archived":false}`,
 `{"id":23096959,"full_name":"golang/go","visibility":"public","default_branch":"main","archived":false}`,
 `{"id":23096959,"full_name":"golang/go","private":false,"default_branch":"main","archived":false}`,
 }{
  c:=&http.Client{Transport:transport(func(*http.Request)(*http.Response,error){return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(body))},nil})}
  if _,e:=observe(context.Background(),c,"golang/go");e==nil{t.Fatal("bad identity accepted")}
 }
}

func TestJobCredentialTransportBoundary(t *testing.T){
 calls:=0
 x:=nativeReadTransport{token:strings.Repeat("x",40),next:transport(func(r *http.Request)(*http.Response,error){
  calls++
  if r.Header.Get("Authorization")!="Bearer "+strings.Repeat("x",40){t.Fatal("missing bounded synthetic header")}
  return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader("{}"))},nil
 })}
 for _,url:=range []string{"https://example.org/repos/golang/go","https://api.github.com/repos/outside/allowlist","https://api.github.com/repos/golang/go?redirect=true","http://api.github.com/repos/golang/go"} {
  req,_:=http.NewRequest("GET",url,nil)
  if _,e:=x.RoundTrip(req);e==nil{t.Fatal("unapproved request reached provider")}
 }
 req,_:=http.NewRequest("PATCH","https://api.github.com/repos/golang/go",nil)
 if _,e:=x.RoundTrip(req);e==nil||calls!=0{t.Fatal("unapproved effect reached provider")}
 req,_=http.NewRequest("GET","https://api.github.com/repos/golang/go",nil)
 resp,e:=x.RoundTrip(req);if e!=nil||calls!=1{t.Fatal("allowed read not executed")};resp.Body.Close()
}
