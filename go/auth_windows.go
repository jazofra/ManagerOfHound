//go:build windows

package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// integratedBind authenticates using the current Windows logon session via
// SSPI/Kerberos. This mirrors the PowerShell collector, which relied on
// System.DirectoryServices using the caller's Windows credentials with no
// password prompt.
func integratedBind(conn *ldap.Conn, server string) error {
	client, err := newSSPIClient(conn)
	if err != nil {
		return fmt.Errorf("initialize SSPI client: %w", err)
	}
	defer client.Close()

	spn := ldapSPN(server)
	if err := conn.GSSAPIBind(client, spn, ""); err != nil {
		return fmt.Errorf("integrated (GSSAPI/SSPI) bind to %q failed: %w", spn, err)
	}
	return nil
}

func newSSPIClient(conn *ldap.Conn) (*gssapi.SSPIClient, error) {
	if state, ok := conn.TLSConnectionState(); ok && len(state.PeerCertificates) > 0 {
		return gssapi.NewSSPIClientWithChannelBinding(state.PeerCertificates[0])
	}
	return gssapi.NewSSPIClient()
}

func ldapSPN(server string) string {
	return "ldap/" + spnHost(server)
}

func spnHost(server string) string {
	host := strings.TrimSpace(server)
	if parsed, err := url.Parse(host); err == nil && parsed.Host != "" {
		host = parsed.Host
	}
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return strings.TrimSuffix(host, ".")
}
