package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// userRecord is a single AD user with an assigned manager, as returned by the
// directory search.
type userRecord struct {
	DN        string // distinguishedName
	SID       string // resolved objectSid
	ManagerDN string // manager attribute (a distinguishedName)
}

// managerLookup resolves the SID of a manager that was not present in the
// initial result set. It mirrors the per-manager LDAP fallback in the
// PowerShell collector.
type managerLookup func(managerDN string) (string, error)

// buildEdges turns user records into ManagerOf edges. It first builds a cache of
// DN -> SID from the records themselves (so managers already in the result set
// need no extra query), then resolves any remaining managers via lookup. The
// lookup result is cached too. This is pure logic with no LDAP dependency, which
// keeps it unit-testable.
func buildEdges(records []userRecord, lookup managerLookup, logf func(string, ...any)) []Edge {
	cache := make(map[string]string, len(records))
	for _, r := range records {
		cache[r.DN] = r.SID
	}
	logf("Built cache with %d entries", len(cache))

	edges := make([]Edge, 0, len(records))
	for _, r := range records {
		managerSID, ok := cache[r.ManagerDN]
		if !ok {
			sid, err := lookup(r.ManagerDN)
			if err != nil {
				logf("Could not get SID for manager %q: %v", r.ManagerDN, err)
				continue
			}
			cache[r.ManagerDN] = sid
			managerSID = sid
			logf("Manager of %s resolved via LDAP: %s", r.SID, r.ManagerDN)
		} else {
			logf("Manager of %s found in cache: %s", r.SID, r.ManagerDN)
		}

		edges = append(edges, newManagerEdge(managerSID, r.SID))
	}

	return edges
}

// ldapConfig holds the connection and search parameters for a collection run.
type ldapConfig struct {
	Server     string // DC hostname or IP
	Port       int    // LDAP port (389 / 636)
	UseSSL     bool   // use LDAPS
	SkipVerify bool   // skip TLS certificate verification
	Username   string // bind user (UPN, DOMAIN\user, or DN); empty for integrated auth
	Password   string // bind password
	Domain     string // NTLM domain (parsed from Username when empty)
	NTLM       bool   // use NTLM bind instead of simple/integrated bind
	SearchBase string // base DN; resolved from RootDSE when empty
}

// collect connects to the directory, searches for users with managers and
// returns the resulting ManagerOf edges.
func collect(cfg ldapConfig, verbose bool) ([]Edge, error) {
	logf := func(format string, args ...any) {
		if verbose {
			log.Printf(format, args...)
		}
	}

	conn, err := dial(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := authenticate(conn, cfg, logf); err != nil {
		return nil, err
	}

	base := cfg.SearchBase
	if base == "" {
		base, err = defaultNamingContext(conn)
		if err != nil {
			return nil, fmt.Errorf("could not determine default naming context (supply -searchbase): %w", err)
		}
		logf("Resolved search base from RootDSE: %s", base)
	}

	records, err := searchUsers(conn, base, logf)
	if err != nil {
		return nil, err
	}
	logf("Found %d users with managers", len(records))

	lookup := func(managerDN string) (string, error) {
		return lookupSID(conn, managerDN)
	}

	return buildEdges(records, lookup, logf), nil
}

// authenticate binds the connection using the configured method:
//
//   - NTLM bind when -ntlm is set (works over a tunnel where Kerberos cannot
//     resolve an SPN, e.g. ZPA/VPN to a non-joined client);
//   - simple bind when a username is supplied without -ntlm;
//   - integrated SSPI/Kerberos auth (current Windows logon) otherwise,
//     matching the PowerShell collector's default.
func authenticate(conn *ldap.Conn, cfg ldapConfig, logf func(string, ...any)) error {
	switch {
	case cfg.NTLM:
		if cfg.Username == "" {
			return fmt.Errorf("-ntlm requires -username")
		}
		domain, user := splitDomainUser(cfg.Username, cfg.Domain)
		logf("NTLM bind as %s\\%s", domain, user)
		if err := conn.NTLMBind(domain, user, cfg.Password); err != nil {
			return fmt.Errorf("NTLM bind as %q failed: %w", cfg.Username, err)
		}
	case cfg.Username != "":
		logf("Simple bind as %s", cfg.Username)
		if err := conn.Bind(cfg.Username, cfg.Password); err != nil {
			return fmt.Errorf("simple bind as %q failed (the DC may require LDAPS via -ssl, or try -ntlm): %w", cfg.Username, err)
		}
	default:
		logf("No username supplied; using integrated Windows authentication")
		if err := integratedBind(conn, cfg.Server); err != nil {
			return fmt.Errorf("%w\n  hint: integrated Kerberos needs a domain-joined host with a reachable KDC; over a tunnel/VPN use -username with -ntlm instead", err)
		}
	}
	return nil
}

// splitDomainUser derives the NTLM domain and bare account name from an explicit
// domain plus a username that may be in DOMAIN\user, user@domain, or bare form.
func splitDomainUser(username, domain string) (string, string) {
	if i := strings.IndexByte(username, '\\'); i >= 0 {
		if domain == "" {
			domain = username[:i]
		}
		return domain, username[i+1:]
	}
	if i := strings.IndexByte(username, '@'); i >= 0 {
		if domain == "" {
			domain = username[i+1:]
		}
		return domain, username[:i]
	}
	return domain, username
}

// dial opens a connection to the directory server, using LDAPS when requested.
func dial(cfg ldapConfig) (*ldap.Conn, error) {
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port))
	if cfg.UseSSL {
		tlsCfg := &tls.Config{ServerName: cfg.Server, InsecureSkipVerify: cfg.SkipVerify}
		conn, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(tlsCfg))
		if err != nil {
			return nil, fmt.Errorf("ldaps dial %s failed: %w", addr, err)
		}
		return conn, nil
	}
	conn, err := ldap.DialURL("ldap://" + addr)
	if err != nil {
		return nil, fmt.Errorf("ldap dial %s failed: %w", addr, err)
	}
	return conn, nil
}

// defaultNamingContext reads the domain base DN from the server's RootDSE.
func defaultNamingContext(conn *ldap.Conn) (string, error) {
	req := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{"defaultNamingContext"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("RootDSE returned no entries")
	}
	dnc := res.Entries[0].GetAttributeValue("defaultNamingContext")
	if dnc == "" {
		return "", fmt.Errorf("defaultNamingContext attribute is empty")
	}
	return dnc, nil
}

// userFilter selects person/user objects that have a manager assigned.
const userFilter = "(&(objectCategory=person)(objectClass=user)(manager=*))"

// searchUsers performs a paged search for users with managers and extracts the
// fields needed to build edges.
func searchUsers(conn *ldap.Conn, base string, logf func(string, ...any)) ([]userRecord, error) {
	req := ldap.NewSearchRequest(
		base,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		userFilter,
		[]string{"objectSid", "manager", "distinguishedName"},
		nil,
	)

	res, err := conn.SearchWithPaging(req, 1000)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	records := make([]userRecord, 0, len(res.Entries))
	for _, entry := range res.Entries {
		raw := entry.GetRawAttributeValue("objectSid")
		if len(raw) == 0 {
			logf("Skipping %s: no objectSid", entry.DN)
			continue
		}
		sid, err := parseSID(raw)
		if err != nil {
			logf("Skipping %s: %v", entry.DN, err)
			continue
		}

		dn := entry.GetAttributeValue("distinguishedName")
		if dn == "" {
			dn = entry.DN
		}

		records = append(records, userRecord{
			DN:        dn,
			SID:       sid,
			ManagerDN: entry.GetAttributeValue("manager"),
		})
	}

	return records, nil
}

// lookupSID resolves the objectSid of a single object by its DN. Used for
// managers that fall outside the initial result set.
func lookupSID(conn *ldap.Conn, dn string) (string, error) {
	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{"objectSid"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("no entry for %q", dn)
	}
	raw := res.Entries[0].GetRawAttributeValue("objectSid")
	if len(raw) == 0 {
		return "", fmt.Errorf("no objectSid for %q", dn)
	}
	return parseSID(raw)
}
