// Command lattice reads fleet data and proposes service plans via CLI or stdio MCP.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/internal/fleetread"
	"github.com/LatticeNet/lattice-sdk/mcpserver"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, in io.Reader, out, diag io.Writer) int {
	var cfg apiclient.Config
	global := flag.NewFlagSet("lattice", flag.ContinueOnError)
	global.SetOutput(diag)
	global.StringVar(&cfg.Server, "server", "", "Server URL (LATTICE_URL)")
	global.StringVar(&cfg.TokenFile, "token-file", "", "Bearer token file (LATTICE_TOKEN_FILE, otherwise LATTICE_TOKEN)")
	global.BoolVar(&cfg.AllowInsecureHTTP, "allow-insecure-http", false, "Allow HTTP outside loopback")
	global.Usage = func() {
		fmt.Fprintln(diag, "Usage: lattice [flags] services|service <id>|names|nodes|placement|incidents|propose|mcp [options]")
		global.PrintDefaults()
	}
	if err := global.Parse(args); err != nil {
		return flagExit(err)
	}
	if global.NArg() == 0 {
		global.Usage()
		return 2
	}
	name, rest := global.Arg(0), global.Args()[1:]
	if name == "propose" {
		return runProposal(ctx, cfg, rest, out, diag)
	}
	var cmd fleetread.Command
	for _, candidate := range fleetread.Commands {
		if name == candidate.Name {
			cmd = candidate
			break
		}
	}
	if cmd.Name == "" && name != "mcp" {
		fmt.Fprintln(diag, "only read-only commands and service proposals are available; use lattice propose for review")
		return 2
	}
	q := url.Values{}
	var raw bool
	if name != "mcp" {
		fs := flag.NewFlagSet(name, flag.ContinueOnError)
		fs.SetOutput(diag)
		fs.BoolVar(&raw, "json", false, "Print raw JSON")
		if name == "service" {
			if len(rest) == 0 || strings.TrimSpace(rest[0]) == "" || strings.HasPrefix(rest[0], "-") {
				fmt.Fprintln(diag, "Usage: lattice service <id> [--range 24h] [-json]")
				return 2
			}
			q.Set("id", rest[0])
			rest = rest[1:]
		}
		registerFilters(fs, cmd)
		if err := fs.Parse(rest); err != nil {
			return flagExit(err)
		}
		if fs.NArg() != 0 {
			fs.Usage()
			return 2
		}
		fs.Visit(func(f *flag.Flag) {
			key, value := strings.ReplaceAll(f.Name, "-", "_"), f.Value.String()
			switch key {
			case "json":
				return
			case "node":
				key = "node_id"
			case "system":
				if value != "true" {
					return
				}
				value = "1"
			}
			q.Set(key, value)
		})
	} else if len(rest) != 0 {
		global.Usage()
		return 2
	}
	client, err := apiclient.New(cfg)
	if err == nil {
		if name == "mcp" {
			err = mcpserver.Serve(ctx, client, in, out)
		} else {
			err = printRead(ctx, client, cmd, q, raw, out)
		}
	}
	if err != nil {
		fmt.Fprintln(diag, apiclient.SanitizeText(err.Error()))
		return 1
	}
	return 0
}

func printRead(ctx context.Context, client *apiclient.Client, cmd fleetread.Command, q url.Values, raw bool, out io.Writer) error {
	body, err := cmd.Read(ctx, client, q)
	if err != nil {
		return err
	}
	if !raw {
		return render(out, cmd.Name, body)
	}
	// Pipes and files get the original JSON. A terminal must not interpret
	// literal directional overrides even when displaying JSON.
	if f, ok := out.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			body = []byte(apiclient.SanitizeText(string(body)))
		}
	}
	if len(body) == 0 || body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	_, err = out.Write(body)
	return err
}

func flagExit(err error) int {
	if err == flag.ErrHelp {
		return 0
	}
	return 2
}

func registerFilters(fs *flag.FlagSet, cmd fleetread.Command) {
	for key, p := range cmd.Params {
		if key == "id" {
			continue
		}
		if key == "node_id" {
			key = "node"
		}
		switch p.Type {
		case "boolean":
			fs.Bool(key, false, p.Description)
		case "integer":
			fs.Int(key, 0, p.Description)
		case "number":
			fs.Float64(key, 0, p.Description)
		default:
			fs.String(key, "", p.Description)
		}
		if strings.Contains(key, "_") {
			fs.Var(fs.Lookup(key).Value, strings.ReplaceAll(key, "_", "-"), p.Description)
		}
	}
}
