use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::process;

#[derive(Debug, Clone)]
struct ADObject {
    properties: HashMap<String, Vec<String>>,
}

impl ADObject {
    fn new() -> Self {
        ADObject {
            properties: HashMap::new(),
        }
    }

    fn add_property(&mut self, key: String, value: String) {
        self.properties
            .entry(key.to_lowercase())
            .or_default()
            .push(value);
    }

    fn get_property(&self, key: &str) -> Option<&Vec<String>> {
        self.properties.get(&key.to_lowercase())
    }

    fn get_single_property(&self, key: &str) -> Option<String> {
        self.get_property(key)
            .and_then(|values| values.first())
            .cloned()
    }

    fn contains_value(&self, search_value: &str) -> bool {
        self.properties
            .values()
            .any(|values| values.iter().any(|v| v.eq_ignore_ascii_case(search_value)))
    }
}

struct LDAPDatabase {
    objects: Vec<ADObject>,
    dn_to_index: HashMap<String, usize>,
}

impl LDAPDatabase {
    fn new() -> Self {
        LDAPDatabase {
            objects: Vec::new(),
            dn_to_index: HashMap::new(),
        }
    }

    fn add_object(&mut self, obj: ADObject) {
        // Look for DN in either "dn" or "distinguishedname" property
        let dn_value = obj
            .get_property("dn")
            .or_else(|| obj.get_property("distinguishedname"))
            .and_then(|values| values.first());

        if let Some(dn) = dn_value {
            self.dn_to_index
                .insert(normalize_dn(dn), self.objects.len());
        }
        self.objects.push(obj);
    }

    fn find_by_search(&self, search_term: &str) -> Option<usize> {
        self.objects
            .iter()
            .position(|obj| obj.contains_value(search_term))
    }

    fn get_object_by_dn(&self, dn: &str) -> Option<&ADObject> {
        self.dn_to_index
            .get(&normalize_dn(dn))
            .and_then(|&idx| self.objects.get(idx))
    }
}

fn parse_ldap_file(content: &str) -> LDAPDatabase {
    let mut db = LDAPDatabase::new();
    let mut current_object = ADObject::new();

    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            // Blank line indicates end of current object
            if !current_object.properties.is_empty() {
                db.add_object(current_object);
                current_object = ADObject::new();
            }
        } else if let Some(colon_pos) = trimmed.find(':') {
            let key = trimmed[..colon_pos].trim().to_string();
            let value = trimmed[colon_pos + 1..].trim().to_string();

            if !key.is_empty() && !value.is_empty() {
                current_object.add_property(key, value);
            }
        }
    }

    // Don't forget the last object if file doesn't end with blank line
    if !current_object.properties.is_empty() {
        db.add_object(current_object);
    }

    db
}

fn count_group_members(db: &LDAPDatabase, group_dn: &str, visited: &mut HashSet<String>) -> usize {
    let normalized_dn = normalize_dn(group_dn);

    // Prevent circular reference: if we've already processed this group, return 0
    if visited.contains(&normalized_dn) {
        return 0;
    }
    visited.insert(normalized_dn.clone());

    // Count direct members (objects that have this group in their memberof)
    let mut count = 0;
    for obj in &db.objects {
        if let Some(memberof_values) = obj.get_property("memberof")
            && memberof_values
                .iter()
                .any(|dn| normalize_dn(dn) == normalized_dn)
        {
            count += 1;
            // If this object is a group, recursively count its members
            if let Some(obj_dn) = obj
                .get_single_property("dn")
                .or_else(|| obj.get_single_property("distinguishedname"))
                && obj
                    .get_property("objectclass")
                    .map(|ocs| ocs.iter().any(|oc| oc.eq_ignore_ascii_case("group")))
                    .unwrap_or(false)
            {
                count += count_group_members(db, &obj_dn, visited);
            }
        }
    }
    count
}

fn resolve_groups(
    db: &LDAPDatabase,
    account_dn: &str,
    visited: &mut HashSet<String>,
    groups: &mut Vec<(String, String)>,
) {
    if let Some(account) = db.get_object_by_dn(account_dn)
        && let Some(memberof_values) = account.get_property("memberof")
    {
        for group_dn in memberof_values {
            let normalized_dn = normalize_dn(group_dn);

            // Prevent circular reference: if we've already processed this group, skip it
            if visited.contains(&normalized_dn) {
                continue;
            }

            visited.insert(normalized_dn);

            // Get the group name from DN (first CN value)
            if let Some(cn) = extract_cn_from_dn(group_dn) {
                groups.push((cn, group_dn.clone()));
            }

            // Recursively resolve nested groups (circular refs prevented by visited set)
            resolve_groups(db, group_dn, visited, groups);
        }
    }
}

fn normalize_dn(dn: &str) -> String {
    dn.to_lowercase()
}

fn extract_cn_from_dn(dn: &str) -> Option<String> {
    // Extract CN from DN like "CN=GroupName,OU=..."
    for part in dn.split(',') {
        let part = part.trim();
        if part.to_uppercase().starts_with("CN=") {
            return Some(part[3..].to_string());
        }
    }
    None
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 3 {
        eprintln!("Usage: {} <ldap_file> <account_name>", args[0]);
        process::exit(1);
    }

    let filename = &args[1];
    let account_name = &args[2];

    // Read the file
    let content = match fs::read_to_string(filename) {
        Ok(content) => content,
        Err(err) => {
            eprintln!("Error reading file '{}': {}", filename, err);
            process::exit(1);
        }
    };

    // Parse LDAP data
    let db = parse_ldap_file(&content);
    eprintln!("Loaded {} objects from {}", db.objects.len(), filename);

    // Find the account
    let account_index = match db.find_by_search(account_name) {
        Some(idx) => idx,
        None => {
            eprintln!("Account '{}' not found", account_name);
            process::exit(1);
        }
    };

    // Resolve all groups
    let mut visited = HashSet::new();
    let mut groups = Vec::new();

    let account_dn = db.objects[account_index]
        .get_single_property("dn")
        .or_else(|| db.objects[account_index].get_single_property("distinguishedname"))
        .unwrap_or_default();

    resolve_groups(&db, &account_dn, &mut visited, &mut groups);

    // Sort groups for consistent output
    groups.sort_by(|a, b| a.0.cmp(&b.0));

    // Print results
    for (group_name, group_dn) in &groups {
        let mut member_visited = HashSet::new();
        let member_count = count_group_members(&db, group_dn, &mut member_visited);
        println!("{} ({})", group_name, member_count);
    }
    println!("Total groups: {}", groups.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ad_object_creation() {
        let obj = ADObject::new();
        assert!(obj.properties.is_empty());
    }

    #[test]
    fn test_ad_object_add_property() {
        let mut obj = ADObject::new();
        obj.add_property("samaccountname".to_string(), "john.doe".to_string());

        assert_eq!(
            obj.get_single_property("samaccountname"),
            Some("john.doe".to_string())
        );
    }

    #[test]
    fn test_ad_object_property_case_insensitive() {
        let mut obj = ADObject::new();
        obj.add_property("SamAccountName".to_string(), "john.doe".to_string());

        assert_eq!(
            obj.get_single_property("samaccountname"),
            Some("john.doe".to_string())
        );
        assert_eq!(
            obj.get_single_property("SAMACCOUNTNAME"),
            Some("john.doe".to_string())
        );
    }

    #[test]
    fn test_ad_object_multiple_values() {
        let mut obj = ADObject::new();
        obj.add_property("memberof".to_string(), "CN=Group1,DC=example".to_string());
        obj.add_property("memberof".to_string(), "CN=Group2,DC=example".to_string());

        let values = obj.get_property("memberof").unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0], "CN=Group1,DC=example");
        assert_eq!(values[1], "CN=Group2,DC=example");
    }

    #[test]
    fn test_ad_object_contains_value() {
        let mut obj = ADObject::new();
        obj.add_property("samaccountname".to_string(), "john.doe".to_string());
        obj.add_property("displayname".to_string(), "John Doe".to_string());

        assert!(obj.contains_value("john.doe"));
        assert!(obj.contains_value("John Doe"));
        assert!(obj.contains_value("JOHN.DOE")); // case insensitive
        assert!(!obj.contains_value("jane.doe"));
    }

    #[test]
    fn test_extract_cn_from_dn() {
        assert_eq!(
            extract_cn_from_dn("CN=Engineering,OU=Groups,DC=example,DC=com"),
            Some("Engineering".to_string())
        );

        assert_eq!(
            extract_cn_from_dn("CN=John Doe,OU=Users,DC=example,DC=com"),
            Some("John Doe".to_string())
        );
    }

    #[test]
    fn test_extract_cn_from_dn_invalid() {
        assert_eq!(extract_cn_from_dn("OU=Groups,DC=example,DC=com"), None);
    }

    #[test]
    fn test_parse_ldap_file_single_object() {
        let content = "dn: CN=User,DC=example,DC=com\nsamaccountname: user1\nobjectclass: user\n";
        let db = parse_ldap_file(content);

        assert_eq!(db.objects.len(), 1);
        assert_eq!(
            db.objects[0].get_single_property("samaccountname"),
            Some("user1".to_string())
        );
    }

    #[test]
    fn test_parse_ldap_file_multiple_objects() {
        let content = "dn: CN=User1,DC=example,DC=com\nsamaccountname: user1\n\ndn: CN=User2,DC=example,DC=com\nsamaccountname: user2\n";
        let db = parse_ldap_file(content);

        assert_eq!(db.objects.len(), 2);
        assert_eq!(
            db.objects[0].get_single_property("samaccountname"),
            Some("user1".to_string())
        );
        assert_eq!(
            db.objects[1].get_single_property("samaccountname"),
            Some("user2".to_string())
        );
    }

    #[test]
    fn test_parse_ldap_file_multiple_values() {
        let content = "dn: CN=User,DC=example,DC=com\nmemberof: CN=Group1,DC=example\nmemberof: CN=Group2,DC=example\n";
        let db = parse_ldap_file(content);

        assert_eq!(db.objects.len(), 1);
        let memberof = db.objects[0].get_property("memberof").unwrap();
        assert_eq!(memberof.len(), 2);
    }

    #[test]
    fn test_ldap_database_add_object() {
        let mut db = LDAPDatabase::new();
        let mut obj = ADObject::new();
        obj.add_property("dn".to_string(), "CN=Test,DC=example,DC=com".to_string());

        db.add_object(obj);

        assert_eq!(db.objects.len(), 1);
        assert!(db.dn_to_index.contains_key("cn=test,dc=example,dc=com"));
    }

    #[test]
    fn test_ldap_database_find_by_search() {
        let mut db = LDAPDatabase::new();
        let mut obj = ADObject::new();
        obj.add_property("samaccountname".to_string(), "john.doe".to_string());
        obj.add_property("displayname".to_string(), "John Doe".to_string());

        db.add_object(obj);

        assert_eq!(db.find_by_search("john.doe"), Some(0));
        assert_eq!(db.find_by_search("John Doe"), Some(0));
        assert_eq!(db.find_by_search("nonexistent"), None);
    }

    #[test]
    fn test_ldap_database_get_object_by_dn() {
        let mut db = LDAPDatabase::new();
        let mut obj = ADObject::new();
        obj.add_property("dn".to_string(), "CN=Test,DC=example,DC=com".to_string());

        db.add_object(obj);

        let retrieved = db.get_object_by_dn("CN=Test,DC=example,DC=com");
        assert!(retrieved.is_some());

        // Test case insensitivity
        let retrieved_lower = db.get_object_by_dn("cn=test,dc=example,dc=com");
        assert!(retrieved_lower.is_some());
    }

    #[test]
    fn test_resolve_groups_simple() {
        let mut db = LDAPDatabase::new();

        // Add a user
        let mut user = ADObject::new();
        user.add_property("dn".to_string(), "CN=John,DC=example,DC=com".to_string());
        user.add_property(
            "memberof".to_string(),
            "CN=Engineering,DC=example,DC=com".to_string(),
        );
        db.add_object(user);

        // Add a group
        let mut group = ADObject::new();
        group.add_property(
            "dn".to_string(),
            "CN=Engineering,DC=example,DC=com".to_string(),
        );
        db.add_object(group);

        let mut visited = HashSet::new();
        let mut groups = Vec::new();

        resolve_groups(&db, "CN=John,DC=example,DC=com", &mut visited, &mut groups);

        assert_eq!(groups.len(), 1);
        assert!(groups.iter().any(|(name, _)| name == "Engineering"));
    }

    #[test]
    fn test_resolve_groups_nested() {
        let mut db = LDAPDatabase::new();

        // Add a user
        let mut user = ADObject::new();
        user.add_property("dn".to_string(), "CN=John,DC=example,DC=com".to_string());
        user.add_property(
            "memberof".to_string(),
            "CN=Engineering,DC=example,DC=com".to_string(),
        );
        db.add_object(user);

        // Add a child group
        let mut child_group = ADObject::new();
        child_group.add_property(
            "dn".to_string(),
            "CN=Engineering,DC=example,DC=com".to_string(),
        );
        child_group.add_property(
            "memberof".to_string(),
            "CN=All Staff,DC=example,DC=com".to_string(),
        );
        db.add_object(child_group);

        // Add a parent group
        let mut parent_group = ADObject::new();
        parent_group.add_property(
            "dn".to_string(),
            "CN=All Staff,DC=example,DC=com".to_string(),
        );
        db.add_object(parent_group);

        let mut visited = HashSet::new();
        let mut groups = Vec::new();

        resolve_groups(&db, "CN=John,DC=example,DC=com", &mut visited, &mut groups);

        assert_eq!(groups.len(), 2);
        assert!(groups.iter().any(|(name, _)| name == "Engineering"));
        assert!(groups.iter().any(|(name, _)| name == "All Staff"));
    }

    #[test]
    fn test_resolve_groups_circular_reference() {
        let mut db = LDAPDatabase::new();

        // Add a user
        let mut user = ADObject::new();
        user.add_property("dn".to_string(), "CN=John,DC=example,DC=com".to_string());
        user.add_property(
            "memberof".to_string(),
            "CN=Group1,DC=example,DC=com".to_string(),
        );
        db.add_object(user);

        // Add Group1 with circular reference
        let mut group1 = ADObject::new();
        group1.add_property("dn".to_string(), "CN=Group1,DC=example,DC=com".to_string());
        group1.add_property(
            "memberof".to_string(),
            "CN=Group2,DC=example,DC=com".to_string(),
        );
        db.add_object(group1);

        // Add Group2 with reference back to Group1
        let mut group2 = ADObject::new();
        group2.add_property("dn".to_string(), "CN=Group2,DC=example,DC=com".to_string());
        group2.add_property(
            "memberof".to_string(),
            "CN=Group1,DC=example,DC=com".to_string(),
        );
        db.add_object(group2);

        let mut visited = HashSet::new();
        let mut groups = Vec::new();

        // This should not infinite loop due to the visited set
        resolve_groups(&db, "CN=John,DC=example,DC=com", &mut visited, &mut groups);

        assert_eq!(groups.len(), 2);
        assert!(groups.iter().any(|(name, _)| name == "Group1"));
        assert!(groups.iter().any(|(name, _)| name == "Group2"));
    }

    #[test]
    fn test_parse_ldap_with_distinguishedname() {
        let content = "distinguishedname: CN=User,DC=example,DC=com\nsamaccountname: user1\n";
        let db = parse_ldap_file(content);

        assert_eq!(db.objects.len(), 1);
        assert!(db.dn_to_index.contains_key("cn=user,dc=example,dc=com"));
    }
}
