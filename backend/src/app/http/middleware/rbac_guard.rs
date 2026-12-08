use std::{collections::HashMap, sync::OnceLock};

use serde::Deserialize;

#[derive(Deserialize)]
struct RolePermissions {
    permissions: Vec<String>,
    managed_roles: Vec<String>,
}

fn matrix() -> &'static HashMap<String, RolePermissions> {
    static MATRIX: OnceLock<HashMap<String, RolePermissions>> = OnceLock::new();
    MATRIX.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../../database/seeders/control_plane_rbac.json"
        ))
        .expect("the embedded RBAC matrix must be valid JSON")
    })
}

pub fn allows(role: &str, permission: &str) -> bool {
    matrix().get(role).is_some_and(|entry| {
        entry
            .permissions
            .iter()
            .any(|allowed| allowed == permission)
    })
}

pub fn can_manage_role(actor: &str, target: &str) -> bool {
    matrix()
        .get(actor)
        .is_some_and(|entry| entry.managed_roles.iter().any(|allowed| allowed == target))
}

pub fn permissions_for_role(role: &str) -> Vec<String> {
    matrix()
        .get(role)
        .map(|entry| entry.permissions.clone())
        .unwrap_or_default()
}
