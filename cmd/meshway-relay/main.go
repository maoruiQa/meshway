package main

import (
	"crypto/tls"
	"log"
	"meshway/internal/relay"
	"net"
	"net/rpc"
	"os"
	"path/filepath"
)

func main() {
	addr := ":" + os.Getenv("MESHWAY_RELAY_PORT")
	u, e := net.ResolveUDPAddr("udp", addr)
	check(e)
	udp, e := net.ListenUDP("udp", u)
	check(e)
	h := relay.NewHub(udp)
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	pair, e := tls.LoadX509KeyPair(filepath.Join(dir, "chain"), filepath.Join(dir, "key"))
	check(e)
	ln, e := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	check(e)
	check(rpc.Register(h))
	sock := os.Getenv("MESHWAY_RELAY_SOCKET")
	if sock == "" {
		sock = "/run/meshway-relay/control.sock"
	}
	os.Remove(sock)
	local, e := net.Listen("unix", sock)
	check(e)
	go rpc.Accept(local)
	go func() { check(h.ServeUDP()) }()
	check(h.ServeTLS(ln))
}
func check(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
