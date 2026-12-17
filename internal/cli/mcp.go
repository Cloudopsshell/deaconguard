package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"deaconguard/internal/buildinfo"
	"deaconguard/internal/mcp"
)

// runMCP serves DeaconGuard's tools to an AI assistant over standard input
// and output, reading the server's API with an API token. Messages to the
// person go to standard error, since standard output is the protocol's.
func runMCP(arguments []string, input io.Reader, output, diagnostics io.Writer) error {
	address, tokenFile, caFile := os.Getenv("DEACONGUARD_URL"), "", os.Getenv("DEACONGUARD_CA_FILE")
	allowScans := false
	for i := 0; i < len(arguments); i++ {
		name, value, inline := strings.Cut(arguments[i], "=")
		next := func() (string, error) {
			if inline {
				return value, nil
			}
			if i+1 >= len(arguments) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			i++
			return arguments[i], nil
		}
		var err error
		switch name {
		case "--url":
			address, err = next()
		case "--token-file":
			tokenFile, err = next()
		case "--ca-file":
			caFile, err = next()
		case "--allow-scans":
			allowScans = true
		case "--token":
			return errors.New("do not pass the token on the command line, where other accounts can see it; use --token-file FILE or DEACONGUARD_API_TOKEN")
		default:
			return fmt.Errorf("unknown option %q; usage: deaconguard mcp --url URL [--token-file FILE] [--ca-file FILE] [--allow-scans]", arguments[i])
		}
		if err != nil {
			return err
		}
	}
	if address == "" {
		return errors.New("give the DeaconGuard server's address with --url or DEACONGUARD_URL, such as https://deaconguard.example.com:8443")
	}
	token := os.Getenv("DEACONGUARD_API_TOKEN")
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return fmt.Errorf("read the API token: %w", err)
		}
		token = string(data)
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("give an API token with --token-file FILE or DEACONGUARD_API_TOKEN; create one under My account, API tokens, with the Viewer role")
	}
	var ca []byte
	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read the CA file: %w", err)
		}
		ca = data
	}
	client, err := mcp.NewClient(address, token, ca, buildinfo.Version)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Fail at once on a wrong address, certificate or token, where the
	// person setting it up sees it, rather than on the assistant's first
	// question.
	if err := client.Get(ctx, "/api/summary", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(diagnostics, "deaconguard mcp: reading %s%s\n", address, map[bool]string{true: "; it may start scans", false: ", read-only"}[allowScans])
	return mcp.NewServer(client, allowScans, buildinfo.Version, diagnostics).Serve(ctx, input, output)
}
