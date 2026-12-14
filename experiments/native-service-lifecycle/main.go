// Original public synthetic service, not an application implementation.
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if os.Getenv("FIXTURE_MODE") != "ready" || os.Getenv("FIXTURE_RUNTIME") == "" {
		os.Exit(2)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal("listener unavailable")
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := os.WriteFile(filepath.Join(os.Getenv("FIXTURE_RUNTIME"), "endpoint"), []byte(fmt.Sprintln(port)), 0600); err != nil {
		log.Fatal("endpoint receipt unavailable")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "pong")
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second, WriteTimeout: time.Second}
	if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal("service stopped unexpectedly")
	}
}
