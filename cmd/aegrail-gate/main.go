package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/RCooLeR/AegrailGate/internal/gateway"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin-stream" {
		if err := gateway.AdminStream(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "admin-tunnel" {
		flags := flag.NewFlagSet("admin-tunnel", flag.ExitOnError)
		container := flags.String("container", "", "local gateway container ID from docker compose ps -q aegrail-gate")
		flags.Parse(os.Args[2:])
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := gateway.Tunnel(ctx, *container); err != nil {
			log.Fatal(err)
		}
		return
	}
	path := flag.String("config", "/etc/aegrail-gate/config.json", "gateway JSON configuration")
	demoMarker := flag.Bool("demo-marker", false, "enable harmless demo marker in disposable local installations only")
	flag.Parse()
	c, err := gateway.Load(*path)
	c.DemoMarker = *demoMarker
	if err != nil {
		log.Fatal(err)
	}
	tokenPath := os.Getenv("AEGRAIL_GATE_ADMIN_TOKEN_FILE")
	if tokenPath == "" {
		log.Fatal("AEGRAIL_GATE_ADMIN_TOKEN_FILE is required")
	}
	token, err := os.ReadFile(tokenPath)
	if err != nil {
		log.Fatal("cannot read admin token file")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := gateway.Run(ctx, c, strings.TrimSpace(string(token))); err != nil {
		log.Fatal(err)
	}
}
