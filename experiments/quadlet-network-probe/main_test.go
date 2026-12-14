package main

import (
 "strings"
 "testing"
)
func TestSyntheticFixtureBoundaries(t *testing.T){
 seen:=map[string]bool{}
 for _,p:=range cases{
  if p.Name==""||seen[p.Name]{t.Fatalf("duplicate scenario: %q",p.Name)}
  seen[p.Name]=true
  s:=source(p)
  if !strings.Contains(s,"PublishPort="+loopback)||!strings.Contains(s,"Notify=true")||strings.Contains(s,"17865")||strings.Contains(s,"github-admin-mcp"){
   t.Fatalf("fixture source scope invalid: %s",p.Name)
  }
 }
 if len(cases)!=6{t.Fatalf("coverage changed: %d",len(cases))}
}
func TestGeneratorTokenParsing(t *testing.T){
 inputs:=[]struct{s string;ports int;host,notify bool}{
  {"ExecStart=/usr/bin/podman run --publish "+loopback+" --sdnotify=container",1,false,true},
  {"ExecStart=/usr/bin/podman run --publish "+loopback+" --publish 19091:8765",2,false,false},
  {"ExecStart=/usr/bin/podman run --publish="+loopback+" --network host",1,true,false},
  {"ExecStart=/usr/bin/podman run --publish "+loopback+" --net=host",1,true,false},
 }
 for _,tc:=range inputs{p,h,n:=parseGenerated(tc.s);if len(p)!=tc.ports||h!=tc.host||n!=tc.notify{t.Fatalf("parse %q: %#v %t %t",tc.s,p,h,n)}}
}
