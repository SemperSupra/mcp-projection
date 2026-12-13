package main
import("os";"path/filepath";"testing")
func TestExternalStateIdentity(t *testing.T){
 d:=t.TempDir();a,e:=phase(d,"initialize");if e!=nil||len(a.Digest)!=64{t.Fatal(a,e)}
 b,e:=phase(d,"verify");if e!=nil||b.Digest!=a.Digest{t.Fatal(b,e)}
 if _,e:=phase(d,"initialize");e==nil{t.Fatal("duplicate created")}
 if e:=os.WriteFile(filepath.Join(d,"state.txt"),[]byte("tamper"),0600);e!=nil{t.Fatal(e)}
 if _,e:=phase(d,"verify");e==nil{t.Fatal("tamper accepted")}
}
func TestRefusals(t *testing.T){d:=t.TempDir();if _,e:=phase(d,"shell");e==nil{t.Fatal("arbitrary phase")};if _,e:=phase(d,"verify");e==nil{t.Fatal("missing state")}}
