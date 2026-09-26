package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/shuvokhan4248/our-network/internal/transport"
)

func main() {
	mode := flag.String("mode", "server", "run as server or client")
	address := flag.String("address", transport.DefaultAddress, "TCP address to listen on or connect to")
	message := flag.String("message", "hello from our-network client", "message sent by the client")
	flag.Parse()

	switch *mode {
	case "server":
		fmt.Printf("our-network server listening on %s\n", *address)
		if err := transport.ListenAndServeOnce(*address, []byte("hello from our-network server")); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("client exchange completed")
	case "client":
		response, err := transport.Exchange(*address, []byte(*message))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("server response: %s\n", response)
	default:
		fmt.Fprintf(os.Stderr, "unsupported mode %q: use server or client\n", *mode)
		os.Exit(2)
	}
}
