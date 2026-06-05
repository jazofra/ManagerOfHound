// Command managerofhound exports Active Directory manager-subordinate
// relationships as BloodHound OpenGraph "ManagerOf" edges.
//
// It is a Go port of the ManagerOfHound PowerShell collector. Whereas the
// PowerShell version relies on Windows integrated authentication via
// System.DirectoryServices, this port connects over LDAP/LDAPS with an explicit
// bind, so it can run from any platform.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"
)

func main() {
	var (
		server     = flag.String("server", "", "Domain Controller hostname or IP to query (required)")
		port       = flag.Int("port", 0, "LDAP port (defaults to 389, or 636 with -ssl)")
		useSSL     = flag.Bool("ssl", false, "Connect using LDAPS")
		skipVerify = flag.Bool("insecure", false, "Skip TLS certificate verification (with -ssl)")
		username   = flag.String("username", "", "Bind user (UPN, DOMAIN\\user, or DN)")
		password   = flag.String("password", "", "Bind password (prompted securely if omitted)")
		domain     = flag.String("domain", "", "Domain for NTLM auth (parsed from -username if omitted)")
		ntlm       = flag.Bool("ntlm", false, "Authenticate with NTLM instead of a simple/Kerberos bind (works over a tunnel where Kerberos has no SPN)")
		searchBase = flag.String("searchbase", "", "Base DN to search (defaults to the domain's defaultNamingContext)")
		output     = flag.String("output", ".", "Directory to write the output file")
		filename   = flag.String("filename", "", "Output filename (defaults to OpenGraph_ManagerOf_<timestamp>.json)")
		stdout     = flag.Bool("stdout", false, "Write JSON to stdout instead of a file")
		verbose    = flag.Bool("verbose", false, "Enable verbose logging to stderr")
	)
	flag.Parse()

	// Prompt for a password rather than forcing it onto the command line (and
	// into shell history) when a username or NTLM auth is requested.
	pw := *password
	if pw == "" && (*username != "" || *ntlm) {
		entered, err := promptPassword()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		pw = entered
	}

	if err := run(runConfig{
		server:     *server,
		port:       *port,
		useSSL:     *useSSL,
		skipVerify: *skipVerify,
		username:   *username,
		password:   pw,
		domain:     *domain,
		ntlm:       *ntlm,
		searchBase: *searchBase,
		output:     *output,
		filename:   *filename,
		stdout:     *stdout,
		verbose:    *verbose,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// promptPassword reads a password from the terminal without echoing it.
func promptPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", fmt.Errorf("password required: supply -password or run interactively")
	}
	fmt.Fprint(os.Stderr, "Password: ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(b), nil
}

type runConfig struct {
	server     string
	port       int
	useSSL     bool
	skipVerify bool
	username   string
	password   string
	domain     string
	ntlm       bool
	searchBase string
	output     string
	filename   string
	stdout     bool
	verbose    bool
}

func run(rc runConfig) error {
	if rc.server == "" {
		return fmt.Errorf("-server is required")
	}

	port := rc.port
	if port == 0 {
		port = 389
		if rc.useSSL {
			port = 636
		}
	}

	edges, err := collect(ldapConfig{
		Server:     rc.server,
		Port:       port,
		UseSSL:     rc.useSSL,
		SkipVerify: rc.skipVerify,
		Username:   rc.username,
		Password:   rc.password,
		Domain:     rc.domain,
		NTLM:       rc.ntlm,
		SearchBase: rc.searchBase,
	}, rc.verbose)
	if err != nil {
		return err
	}

	if len(edges) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no users found with manager assignments")
	}

	graph := buildGraph(edges)
	data, err := json.Marshal(graph)
	if err != nil {
		return fmt.Errorf("marshal graph: %w", err)
	}

	if rc.stdout {
		_, err = os.Stdout.Write(append(data, '\n'))
		return err
	}

	name := rc.filename
	if name == "" {
		name = fmt.Sprintf("OpenGraph_ManagerOf_%s.json", time.Now().Format("20060102150405"))
	}
	outFile := filepath.Join(rc.output, name)
	if err := os.WriteFile(outFile, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outFile, err)
	}

	fmt.Printf("Export complete: %s\n", outFile)
	fmt.Printf("Processed %d edges\n", len(edges))
	return nil
}
