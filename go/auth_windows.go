//go:build windows

package main

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// integratedBind authenticates using the current Windows logon session via
// SSPI/Kerberos. This mirrors the PowerShell collector, which relied on
// System.DirectoryServices using the caller's Windows credentials with no
// password prompt.
func integratedBind(conn *ldap.Conn, server string) error {
	client, err := gssapi.NewSSPIClient()
	if err != nil {
		return fmt.Errorf("initialize SSPI client: %w", err)
	}
	defer client.Close()

	spn := "ldap/" + server
	if err := conn.GSSAPIBind(client, spn, ""); err != nil {
		return fmt.Errorf("integrated (GSSAPI/SSPI) bind to %q failed: %w", spn, err)
	}
	return nil
}
