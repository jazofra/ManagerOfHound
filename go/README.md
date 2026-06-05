# ManagerOfHound (Go)

A Go port of the [ManagerOfHound](../README.md) PowerShell collector. It exports
Active Directory manager-subordinate relationships as BloodHound
[OpenGraph](https://bloodhound.specterops.io/opengraph/overview) `ManagerOf`
edges.

It connects over LDAP/LDAPS and runs on any platform. On **Windows**, when no
credentials are supplied it authenticates as the current logon session via
SSPI/Kerberos — the same passwordless integrated auth the PowerShell version got
from `System.DirectoryServices`. On other platforms (or to use a different
identity) pass `-username`/`-password` for an explicit bind.

## Build

```bash
cd go
go build -o managerofhound .
```

This produces a single static-ish binary with no runtime dependencies.

## Usage

```bash
# Windows, integrated auth as the current logon (no credentials needed)
managerofhound.exe -server dc01.north.sevenkingdoms.local

# Explicit bind with a UPN (any platform)
./managerofhound \
  -server dc01.north.sevenkingdoms.local \
  -username "arya.stark@north.sevenkingdoms.local" \
  -password '...'

# LDAPS, scoped to a specific OU, writing to a chosen directory
./managerofhound \
  -server dc01.north.sevenkingdoms.local -ssl \
  -username 'NORTH\arya.stark' -password '...' \
  -searchbase "CN=Users,DC=north,DC=sevenkingdoms,DC=local" \
  -output /tmp/out

# Print JSON to stdout instead of a file
./managerofhound -server dc01 -username u -password p -stdout
```

### Flags

| Flag          | Description                                                              |
| ------------- | ------------------------------------------------------------------------ |
| `-server`     | Domain Controller hostname or IP (required).                             |
| `-port`       | LDAP port. Defaults to `389`, or `636` with `-ssl`.                      |
| `-ssl`        | Connect using LDAPS.                                                      |
| `-insecure`   | Skip TLS certificate verification (with `-ssl`).                         |
| `-username`   | Bind user: UPN, `DOMAIN\user`, or DN. Omit on Windows to use integrated auth. |
| `-password`   | Bind password.                                                           |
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

1. Connects to the DC and binds: explicit credentials when `-username` is given,
   otherwise integrated SSPI/Kerberos auth as the current Windows logon.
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
