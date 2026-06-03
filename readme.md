# AD Membership Resolver

A Rust CLI application that parses Active Directory LDAP search output and resolves group memberships for a given account, including nested groups.

## Features

- **LDAP Parsing**: Parses non-wrapped `ldapsearch` output with blank-line separated entries
- **Account Search**: Finds accounts by searching any property value (samaccountname, displayname, etc.)
- **Group Resolution**: Recursively resolves all groups the account is a member of, including nested group memberships
- **Clear Output**: Lists all groups alphabetically with total member count

## Building

```bash
cargo build --release
```

The compiled binary will be at `target/release/ad-membership`.

## Usage

```bash
./ad-membership <ldap_file> <account_name>
```

### Arguments
- `<ldap_file>`: Path to the LDAP search output file
- `<account_name>`: The account to search for (searches all property values)

### Example

```bash
./ad-membership ldapsearch_output.txt john.doe
```

Output:
```
CN=Engineering
CN=Development Team
CN=All Staff
Total groups: 3
```

## LDAP File Format

The input file should contain output from `ldapsearch` with entries separated by blank lines:

```
dn: CN=John Doe,OU=Users,DC=example,DC=com
samaccountname: john.doe
displayname: John Doe
objectclass: user
memberof: CN=Engineering,OU=Groups,DC=example,DC=com
memberof: CN=Development Team,OU=Groups,DC=example,DC=com

dn: CN=Engineering,OU=Groups,DC=example,DC=com
cn: Engineering
objectclass: group
memberof: CN=All Staff,OU=Groups,DC=example,DC=com

dn: CN=Development Team,OU=Groups,DC=example,DC=com
cn: Development Team
objectclass: group
memberof: CN=All Staff,OU=Groups,DC=example,DC=com

dn: CN=All Staff,OU=Groups,DC=example,DC=com
cn: All Staff
objectclass: group
```

## Implementation Details

### Data Structures

- **ADObject**: Represents an AD entry with a map of properties (each property can have multiple values)
- **LDAPDatabase**: Stores all parsed AD objects and provides lookup methods

### Algorithm

1. **Parsing**: Reads the file line by line, grouping lines into objects separated by blank lines
2. **Search**: Finds the target account by searching all property values (case-insensitive)
3. **Group Resolution**: Uses depth-first search with memoization to resolve all groups, including nested ones
4. **Output**: Prints groups alphabetically and displays the total count

## Building and Running

```bash
# Build in debug mode
cargo build

# Run with debug binary
cargo run -- path/to/ldapsearch_output.txt username

# Build for release
cargo build --release

# Run release binary
./target/release/ad-membership path/to/ldapsearch_output.txt username
```
