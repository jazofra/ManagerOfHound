//go:build !windows

package main

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// integratedBind is unavailable off Windows: SSPI/Kerberos integrated auth
// depends on the Windows logon session. Callers must supply explicit
// credentials instead.
func integratedBind(_ *ldap.Conn, _ string) error {
	return fmt.Errorf("no credentials supplied and integrated Windows authentication is only available on Windows; pass -username and -password")
}
