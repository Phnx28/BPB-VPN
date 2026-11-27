// Command bpb-session is the Linux runtime of BPB.
//
// The Flutter app starts it with --socket PATH --assets DIR and speaks NDJSON
// over that private Unix socket. In VPN mode bpb-net starts it as a dedicated
// unprivileged user through pkexec; the session asks its parent for a TUN
// descriptor and keeps Xray, Tor and Psiphon unprivileged.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	fs := flag.NewFlagSet("bpb-session", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socket := fs.String("socket", "", "private Unix socket for the app")
	assets := fs.String("assets", "", "runtime assets (bundle/data/bpb)")
	data := fs.String("data", "", "data directory (default: $XDG_DATA_HOME/bpb)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *socket == "" || *assets == "" {
		fmt.Fprintln(os.Stderr, "bpb-session: --socket and --assets are required")
		os.Exit(2)
	}
	if err := run(config{Socket: *socket, Assets: *assets, Data: *data}); err != nil {
		fmt.Fprintln(os.Stderr, "bpb-session:", err)
		os.Exit(1)
	}
}
