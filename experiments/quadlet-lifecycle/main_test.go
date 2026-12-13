package main
import("net";"os";"path/filepath";"strings";"testing";"time")
func TestExternalStateSurvivalAndRejectCorruption(t *testing.T){
 d:=t.TempDir();a,e:=initialize(d);if e!=nil||len(a)!=64{t.Fatal(a,e)}
 b,e:=initialize(d);if e!=nil||b!=a{t.Fatal(b,e)}
 if e=os.WriteFile(filepath.Join(d,"state.txt"),[]byte("changed"),0600);e!=nil{t.Fatal(e)}
 if _,e=initialize(d);e==nil{t.Fatal("corruption accepted")}
}
func TestNotifyFailClosed(t *testing.T){
 for _,a:=range []string{"","/does/not/exist","@",strings.Repeat("q",108)}{if e:=notify(a);e==nil{t.Fatalf("accepted %q",a)}}
}
func TestRealUnixgramReady(t *testing.T){
 sock:=filepath.Join(t.TempDir(),"notify.sock")
 l,e:=net.ListenUnixgram("unixgram",&net.UnixAddr{Name:sock,Net:"unixgram"});if e!=nil{t.Fatal(e)};defer l.Close()
 if e=notify(sock);e!=nil{t.Fatal(e)}
 _=l.SetReadDeadline(time.Now().Add(time.Second));buf:=make([]byte,128);n,_,e:=l.ReadFromUnix(buf);if e!=nil{t.Fatal(e)}
 if !strings.HasPrefix(string(buf[:n]),"READY=1\n"){t.Fatal("invalid readiness message")}
}
