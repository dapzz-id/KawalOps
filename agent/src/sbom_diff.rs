use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform::{CollectedPackage, PackageKey};

pub const MAX_INVENTORY_PACKAGES: usize = 20_000;

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct SbomState {
    pub inventory_hash: String,
    pub packages: Vec<CollectedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct InventorySubmission {
    pub base_hash: Option<String>,
    pub upsert: Vec<CollectedPackage>,
    pub remove: Vec<PackageKey>,
}

pub fn is_valid_inventory_field(field: &str) -> bool {
    !field.is_empty() && field.len() <= 256 && field.bytes().all(|byte| byte.is_ascii_graphic())
}

pub fn canonicalize_packages(packages: Vec<CollectedPackage>) -> Vec<CollectedPackage> {
    let mut map = BTreeMap::new();
    for pkg in packages {
        if is_valid_inventory_field(&pkg.key.ecosystem)
            && is_valid_inventory_field(&pkg.key.name)
            && is_valid_inventory_field(&pkg.key.architecture)
            && is_valid_inventory_field(&pkg.version)
        {
            map.insert(pkg.key.clone(), pkg);
        }
    }
    map.into_values().take(MAX_INVENTORY_PACKAGES).collect()
}

pub fn compute_inventory_hash(canonical_packages: &[CollectedPackage]) -> Option<String> {
    let json = serde_json::to_vec(canonical_packages).ok()?;
    let digest = Sha256::digest(&json);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Computes either a full inventory submission (if `previous` is `None`) or a minimal delta
/// (`None` when the canonical package set, versions, and active flags are completely unchanged).
pub fn build_inventory_submission(
    previous: Option<&SbomState>,
    current_raw: Vec<CollectedPackage>,
) -> (Option<InventorySubmission>, Vec<CollectedPackage>) {
    let current = canonicalize_packages(current_raw);

    let Some(prev) = previous else {
        return (
            Some(InventorySubmission {
                base_hash: None,
                upsert: current.clone(),
                remove: Vec::new(),
            }),
            current,
        );
    };

    let prev_map: BTreeMap<&PackageKey, &CollectedPackage> =
        prev.packages.iter().map(|pkg| (&pkg.key, pkg)).collect();
    let curr_map: BTreeMap<&PackageKey, &CollectedPackage> =
        current.iter().map(|pkg| (&pkg.key, pkg)).collect();

    let mut upsert = Vec::new();
    for (key, pkg) in &curr_map {
        match prev_map.get(key) {
            Some(old_pkg) if *old_pkg == *pkg => {}
            _ => upsert.push((*pkg).clone()),
        }
    }

    let mut remove = Vec::new();
    for key in prev_map.keys() {
        if !curr_map.contains_key(key) {
            remove.push((*key).clone());
        }
    }

    if upsert.is_empty() && remove.is_empty() {
        return (None, current);
    }

    (
        Some(InventorySubmission {
            base_hash: Some(prev.inventory_hash.clone()),
            upsert,
            remove,
        }),
        current,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str, active: bool) -> CollectedPackage {
        CollectedPackage {
            key: PackageKey {
                ecosystem: "deb".into(),
                name: name.into(),
                architecture: "amd64".into(),
            },
            version: version.into(),
            active,
        }
    }

    #[test]
    fn emits_full_then_minimal_diff_and_skips_unchanged() {
        let initial = vec![pkg("openssl", "3.0.2-0ubuntu1.14", true), pkg("curl", "8.5.0", false)];
        let (sub1, canon1) = build_inventory_submission(None, initial);
        let sub1 = sub1.expect("initial full submission");
        assert!(sub1.base_hash.is_none());
        assert_eq!(sub1.upsert.len(), 2);
        assert!(sub1.remove.is_empty());

        let state = SbomState {
            inventory_hash: compute_inventory_hash(&canon1).unwrap(),
            packages: canon1,
        };

        // Unchanged run produces None (no network upload)
        let (sub_same, _) = build_inventory_submission(
            Some(&state),
            vec![pkg("curl", "8.5.0", false), pkg("openssl", "3.0.2-0ubuntu1.14", true)],
        );
        assert!(sub_same.is_none());

        // Upgrade openssl and remove curl -> emits diff only
        let (sub_diff, _) = build_inventory_submission(
            Some(&state),
            vec![pkg("openssl", "3.0.2-0ubuntu1.16", true), pkg("nginx", "1.24.0", true)],
        );
        let sub_diff = sub_diff.expect("diff submission");
        assert_eq!(sub_diff.base_hash.as_deref(), Some(state.inventory_hash.as_str()));
        assert_eq!(sub_diff.upsert.len(), 2);
        assert_eq!(sub_diff.remove.len(), 1);
        assert_eq!(sub_diff.remove[0].name, "curl");
    }
}
