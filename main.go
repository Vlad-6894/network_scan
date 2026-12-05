package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/Vlad-6894/network_scan/internal/engine"
	model "github.com/Vlad-6894/network_scan/internal/model"
	"github.com/Vlad-6894/network_scan/internal/parser"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "reach" {
		args = args[1:]
	}

	fs := flag.NewFlagSet("reach", flag.ExitOnError)
	dir := fs.String("dir", "./configs", "directory with device configs")
	srcStr := fs.String("src", "", "source IP address")
	dstStr := fs.String("dst", "", "destination IP address")
	proto := fs.String("proto", "ip", "protocol (tcp, udp, icmp, ip)")
	port := fs.Uint("port", 0, "destination port")

	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	if *srcStr == "" || *dstStr == "" {
		fmt.Fprintln(os.Stderr, "error: --src and --dst are required")
		fs.Usage()
		os.Exit(2)
	}

	srcIP, err := netip.ParseAddr(*srcStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --src IP: %v\n", err)
		os.Exit(2)
	}
	dstIP, err := netip.ParseAddr(*dstStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --dst IP: %v\n", err)
		os.Exit(2)
	}

	netModel, err := parser.LoadNetwork(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load network: %v\n", err)
		os.Exit(1)
	}

	pkt := model.Packet{
		SrcIP:   srcIP,
		DstIP:   dstIP,
		Proto:   strings.ToLower(*proto),
		DstPort: uint16(*port),
	}

	res := engine.Trace(netModel, pkt)
	fmt.Println(res.Status)
	if len(res.Path) > 0 {
		fmt.Printf("Path: %s\n", strings.Join(res.Path, " -> "))
	}
	if res.Reason != "" && res.Status != model.StatusAllowed {
		fmt.Printf("Reason: %s\n", res.Reason)
	}
}
