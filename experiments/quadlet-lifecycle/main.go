// Original synthetic rootless systemd/Poman lifecycle fixture; no private data.
package main

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "time"
)

var version = "fixture-one"
const marker = "public-safe-ghops-lifecycle-state-v1\n"

func initialize(dir string)(string,error){
 p:=filepath.Join(dir,"state.txt")
 f,err:=os.OpenFile(p,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err==nil{
  if _,err=f.Write([]byte(marker));err!=nil{_ = f.Close();return "",err}
  if err=f.Sync();err!=nil{_ = f.Close();return "",err}
  if err=f.Close();err!=nil{return "",err}
  d,err:=os.Open(dir);if err!=nil{return "",err};err=d.Sync();_ = d.Close();if err!=nil{return "",err}
 }else if !os.IsExist(err){return "",err}
 b,err:=os.ReadFile(p);if err!=nil{return "",err}
 if string(b)!=marker{return "",errors.New("unexpected external state")}
 h:=sha256.Sum256(b);return hex.EncodeToString(h[:]),nil
}
func notify(addr string) error {
 if addr==""{return errors.New("systemd notification socket absent")}
 if strings.HasPrefix(addr,"@") {addr="\x00"+addr[1:]}
 if len(addr)>107{return errors.New("notification address too long")}
 conn,err:=net.DialUnix("unixgram",nil,&net.UnixAddr{Name:addr,Net:"unixgram"});if err!=nil{return errors.New("notification socket unavailable")}
 defer conn.Close()
 if err=conn.SetWriteDeadline(time.Now().Add(2*time.Second));err!=nil{return err}
 n,err:=io.WriteString(conn,"READY=1\nSTATUS=public synthetic lifecycle fixture ready")
 if err!=nil||n==0{return errors.New("ready notification failed")}
 return nil
}
func healthcheck()error{
 client:=&http.Client{Timeout:2*time.Second}
 r,err:=client.Get("http://127.0.0.1:8765/healthz");if err!=nil{return err}
 defer r.Body.Close();if r.StatusCode!=200{return errors.New("not healthy")};return nil
}
func main(){
 if len(os.Args)==2&&os.Args[1]=="--healthcheck" {if e:=healthcheck();e!=nil{os.Exit(1)};return}
 if len(os.Args)!=1 {os.Exit(2)}
 dig,err:=initialize("/state");if err!=nil{fmt.Fprintln(os.Stderr,"state rejected");os.Exit(3)}
 mux:=http.NewServeMux()
 mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){w.WriteHeader(200)})
 mux.HandleFunc("/version",func(w http.ResponseWriter,r *http.Request){fmt.Fprintln(w,version)})
 mux.HandleFunc("/state",func(w http.ResponseWriter,r *http.Request){fmt.Fprintln(w,dig)})
 l,err:=net.Listen("tcp",":8765");if err!=nil{os.Exit(4)}
 if e:=notify(os.Getenv("NOTIFY_SOCKET"));e!=nil{_ = l.Close();fmt.Fprintln(os.Stderr,"application-owned readiness denied");os.Exit(5)}
 server:=&http.Server{Handler:mux,ReadHeaderTimeout:2*time.Second}
 if e:=server.Serve(l);e!=nil&&e!=http.ErrServerClosed{os.Exit(6)}
}
