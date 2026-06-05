# ManagerOfHound (Go)

A Go port of the [ManagerOfHound](../README.md) PowerShell collector. It exports
Active Directory manager-subordinate relationships as BloodHound
[OpenGraph](https://bloodhound.specterops.io/opengraph/overview) `ManagerOf`
edges.

It connects over LDAP/LDAPS and runs on any platform.

### Authentication

| Scenario | Use |
| -------- | --- |
| Domain-joined Windows host, reachable KDC | **Integrated** (default): omit credentials. Authenticates as the current logon via SSPI/Kerberos — the passwordless auth the PowerShell version got from `System.DirectoryServices`. |
| Over a tunnel/VPN (e.g. ZPA), or a non-joined host where Kerberos has no SPN | **NTLM**: `-ntlm -username DOMAIN\user`. NTLM does not need SPN/Kerberos resolution, so it works where integrated auth fails with *"target is unknown or unreachable"*. |
| LDAPS available, simple credentials | **Simple bind**: `-username ... -ssl`. (Plain LDAP simple binds are often refused by AD's signing policy — prefer `-ssl` or `-ntlm`.) |

If `-password` is omitted, you'll be prompted for it without echo (keeping it out
of shell history).

## Build

```bash
cd go
go build -o managerofhound .
```

This produces a single static-ish binary with no runtime dependencies.

## Usage

```bash
# Domain-joined Windows, integrated auth as the current logon (no credentials)
managerofhound.exe -server dc01.north.sevenkingdoms.local

# Over a tunnel/VPN where Kerberos fails: NTLM (you'll be prompted for password)
managerofhound.exe -server ad005.onehc.net -ntlm -username 'ONEHC\z004fkuk'

# Explicit simple bind with a UPN over LDAPS, scoped to an OU
./managerofhound \
  -server dc01.north.sevenkingdoms.local -ssl \
  -username "arya.stark@north.sevenkingdoms.local" \
  -searchbase "CN=Users,DC=north,DC=sevenkingdoms,DC=local" \
  -output /tmp/out

# Print JSON to stdout instead of a file
./managerofhound -server dc01 -ntlm -username 'CORP\u' -stdout
```

### Flags

| Flag          | Description                                                              |
| ------------- | ------------------------------------------------------------------------ |
| `-server`     | Domain Controller hostname or IP (required).                             |
| `-port`       | LDAP port. Defaults to `389`, or `636` with `-ssl`.                      |
| `-ssl`        | Connect using LDAPS.                                                      |
| `-insecure`   | Skip TLS certificate verification (with `-ssl`).                         |
| `-username`   | Bind user: UPN, `DOMAIN\user`, or DN. Omit on Windows to use integrated auth. |
| `-password`   | Bind password. Prompted securely (no echo) if omitted.                  |
| `-ntlm`       | Authenticate with NTLM (with `-username`). Works over a tunnel where Kerberos has no SPN. |
| `-domain`     | NTLM domain. Parsed from `-username` (`DOMAIN\user` / `user@domain`) when omitted. |
| `-searchbase` | Base DN to search. Defaults to the domain's `defaultNamingContext`.      |
| `-output`     | Directory for the output file. Defaults to the current directory.        |
| `-filename`   | Output filename. Defaults to `OpenGraph_ManagerOf_<timestamp>.json`.     |
| `-stdout`     | Write JSON to stdout instead of a file.                                  |
| `-verbose`    | Verbose logging to stderr.                                               |

## Output

Produces the same OpenGraph document as the PowerShell collector — manager →
subordinate relationships as `ManagerOf` edges keyed by AD SID:

```json
{"metadata":{"source_kind":"ManagerOf"},"graph":{"nodes":[],"edges":[
  {"start":{"value":"S-1-5-21-...-1111","match_by":"id"},
   "end":{"value":"S-1-5-21-...-1110","match_by":"id"},
   "kind":"ManagerOf"}
]}}
```

Ingest the file into BloodHound v8.0+ the same way as the PowerShell output.

## How it works

1. Connects to the DC and binds: NTLM (`-ntlm`) or simple bind when `-username`
   is given, otherwise integrated SSPI/Kerberos auth as the current Windows logon.
2. Resolves the search base from the RootDSE `defaultNamingContext` when one is
   not supplied.
3. Runs a paged search for `(&(objectCategory=person)(objectClass=user)(manager=*))`,
   loading `objectSid`, `manager`, and `distinguishedName`.
4. Builds a `DN → SID` cache from the result set, then resolves each user's
   manager SID from the cache, falling back to a per-manager LDAP lookup for
   managers outside the result set (the result is cached too).
5. Emits one `ManagerOf` edge (manager → subordinate) per resolved relationship.

`objectSid` binary values are decoded to their canonical `S-1-5-21-...` string
form, matching `System.Security.Principal.SecurityIdentifier`.

## Tests

```bash
cd go
go test ./...
```

The tests cover SID decoding, the cache-first/lookup-fallback edge builder, and
the OpenGraph JSON shape (including the round-trip of the repository's sample
output). No live directory is required.
