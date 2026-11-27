// Command probe runs the acceptance probe inside a disposable container.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"bpb/integration/linux/internal/probe"
)

func main() {
	var session, assets, work string
	flag.StringVar(&session, "session", "", "path to bpb-session")
	flag.StringVar(&assets, "assets", "", "runtime assets directory")
	flag.StringVar(&work, "work", "", "writable work directory")
	flag.Parse()

	res, err := probe.Run(context.Background(), probe.Options{
		Session: session,
		Assets:  assets,
		Work:    work,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
	fmt.Println("PASS: real TCP and UDP traffic through SOCKS, listener cleanup after EOF")
}
