<!-- Project instructions for admembership CLI -->

# AD Membership Resolver

A Rust CLI tool that parses LDAP search output and resolves group memberships for an account.

## Features
- Parses LDAP search output (no-wrapped format with blank-line separated entries)
- Searches for accounts by any property value
- Resolves all groups including nested group memberships
- Displays sorted group list with total count

## Building
```
cargo build --release
```

## Running
```
cargo run -- <ldap_file> <account_name>
```

## Example
```
cargo run -- ldapsearch_output.txt john.doe
```
