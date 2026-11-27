// Command bpb-net is the root-owned polkit helper for BPB on Linux.
//
//	pkexec /usr/libexec/bpb-net --socket PATH --assets DIR
//
// It starts bpb-session as a dedicated unprivileged user and answers its
// requests for a TUN device. The session and every core stay unprivileged. See
// the package documentation and README.md.
package main

import (
	"flag"
	"fmt"
	"os"

	"bpb/linux/network/internal/supervisor"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cleanup" {
		if err := supervisor.Cleanup(); err != nil {
			fmt.Fprintln(os.Stderr, "bpb-net:", err)
			os.Exit(1)
		}
		return
	}

	fs := flag.NewFlagSet("bpb-net", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socket := fs.String("socket", "", "Unix socket the session serves")
	assets := fs.String("assets", "", "runtime assets directory")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if err := supervisor.Run(supervisor.Options{Socket: *socket, Assets: *assets}); err != nil {
		fmt.Fprintln(os.Stderr, "bpb-net:", err)
		os.Exit(1)
	}
}
