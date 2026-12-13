// PUBLIC synthetic stateless-image and external-volume replacement fixture.
package main
import("crypto/sha256";"encoding/hex";"encoding/json";"errors";"fmt";"os";"path/filepath")
const sentinel="original-public-disposable-state-v1\n"
type Receipt struct {Phase string `json:"phase"`;UID int `json:"uid"`;GID int `json:"gid"`;Digest string `json:"digest"`;RootWriteDenied bool `json:"root_write_denied"`}
func phase(dir,action string)(Receipt,error){
 r:=Receipt{Phase:action,UID:os.Getuid(),GID:os.Getgid()};p:=filepath.Join(dir,"state.txt")
 switch action {
 case "initialize":
  f,e:=os.OpenFile(p,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{return r,e}
  if _,e=f.Write([]byte(sentinel));e!=nil{_ = f.Close();return r,e}
  if e=f.Sync();e!=nil{_ = f.Close();return r,e}
  if e=f.Close();e!=nil{return r,e}
  d,e:=os.Open(dir);if e!=nil{return r,e};e=d.Sync();_ = d.Close();if e!=nil{return r,e}
 case "verify":
 default:return r,errors.New("unsupported phase")
 }
 data,e:=os.ReadFile(p);if e!=nil{return r,e}
 if string(data)!=sentinel{return r,errors.New("corrupt state")}
 h:=sha256.Sum256(data);r.Digest=hex.EncodeToString(h[:]);return r,nil
}
func main(){
 if len(os.Args)!=2{fmt.Fprintln(os.Stderr,"one phase required");os.Exit(2)}
 r,e:=phase("/state",os.Args[1]);if e!=nil{fmt.Fprintln(os.Stderr,"state check rejected");os.Exit(3)}
 if os.Getuid()!=10001||os.Getgid()!=10001{fmt.Fprintln(os.Stderr,"wrong UID/GID");os.Exit(4)}
 if e:=os.WriteFile("/rootfs-write-denied",[]byte("x"),0600);e==nil{fmt.Fprintln(os.Stderr,"writable rootfs");os.Exit(5)}
 r.RootWriteDenied=true;if e:=json.NewEncoder(os.Stdout).Encode(r);e!=nil{os.Exit(6)}
}
