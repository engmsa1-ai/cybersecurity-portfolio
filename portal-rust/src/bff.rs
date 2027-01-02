//! Same-origin, narrowly scoped backend-for-frontend transport.
//! The API remains the authority for OIDC, sessions, CSRF, tenant access and RLS.
use axum::{
    body::{Body, to_bytes},
    extract::State,
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode,
        header::{
            ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE,
            LOCATION, ORIGIN, RETRY_AFTER, SET_COOKIE, WWW_AUTHENTICATE,
        },
    },
    response::{IntoResponse, Response},
};
use reqwest::{Client, redirect::Policy};
use std::time::Duration;
use url::Url;

const REQUEST_LIMIT: usize = 1024 * 1024;
const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
const CSRF: HeaderName = HeaderName::from_static("x-csrf-token");

/// Validate the exact JSON contract emitted by the authenticated /api/v1/me
/// endpoint before the portal uses upstream data in server-rendered HTML.
fn has_exact_keys(object: &serde_json::Map<String, serde_json::Value>, expected: &[&str]) -> bool {
    object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
}

pub fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn valid_identity_payload(identity: &serde_json::Value) -> bool {
    let Some(identity) = identity.as_object() else {
        return false;
    };
    if !has_exact_keys(identity, &["user", "memberships"]) {
        return false;
    }
    let Some(user) = identity.get("user").and_then(serde_json::Value::as_object) else {
        return false;
    };
    if !has_exact_keys(user, &["id", "email", "displayName"]) {
        return false;
    }
    let Some(user_id) = user.get("id").and_then(serde_json::Value::as_str) else {
        return false;
    };
    if !valid_uuid(user_id)
        || !["email", "displayName"].iter().all(|key| {
            user.get(*key)
                .is_some_and(|value| value.is_null() || value.is_string())
        })
    {
        return false;
    }

    let Some(memberships) = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let mut tenant_ids = std::collections::HashSet::new();
    memberships.iter().all(|membership| {
        let Some(membership) = membership.as_object() else {
            return false;
        };
        if !has_exact_keys(membership, &["tenantId", "tenantName", "role"]) {
            return false;
        }
        let Some(tenant_id) = membership
            .get("tenantId")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(tenant_name) = membership
            .get("tenantName")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(role) = membership.get("role").and_then(serde_json::Value::as_str) else {
            return false;
        };
        valid_uuid(tenant_id)
            && !tenant_name.trim().is_empty()
            && matches!(
                role,
                "tenant_administrator"
                    | "engagement_manager"
                    | "assessor"
                    | "reviewer"
                    | "client_viewer"
            )
            && tenant_ids.insert(tenant_id)
    })
}

fn valid_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        value[0..4].parse::<u32>(),
        value[5..7].parse::<u32>(),
        value[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year > 0 && day > 0 && day <= max_day
}
pub fn valid_created_at(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 27
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.'
        && b[26] == b'Z'
        && b.iter()
            .enumerate()
            .all(|(i, x)| [4, 7, 10, 13, 16, 19, 26].contains(&i) || x.is_ascii_digit())
        && valid_iso_date(&value[..10])
        && value[11..13].parse::<u8>().is_ok_and(|v| v <= 23)
        && value[14..16].parse::<u8>().is_ok_and(|v| v <= 59)
        && value[17..19].parse::<u8>().is_ok_and(|v| v <= 59)
}
fn valid_engagement_list(payload: &serde_json::Value) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 100 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "name",
                "status",
                "start_date",
                "end_date",
                "created_at",
            ],
        ) {
            return false;
        }
        let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(status) = item.get("status").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(created) = item.get("created_at").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let date_ok = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_iso_date))
        };
        valid_uuid(id)
            && ids.insert(id)
            && !name.trim().is_empty()
            && name.chars().count() <= 160
            && matches!(
                status,
                "draft" | "active" | "in_review" | "completed" | "cancelled"
            )
            && date_ok("start_date")
            && date_ok("end_date")
            && valid_created_at(created)
            && match (
                item.get("start_date").and_then(serde_json::Value::as_str),
                item.get("end_date").and_then(serde_json::Value::as_str),
            ) {
                (Some(a), Some(b)) => b >= a,
                _ => true,
            }
    })
}

fn valid_control_reviewer_list(payload: &serde_json::Value) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 200 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(item, &["user_id", "display_name", "email"]) {
            return false;
        }
        let Some(user_id) = item.get("user_id").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(display_name) = item.get("display_name").and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let email = item.get("email");
        valid_uuid(user_id)
            && ids.insert(user_id)
            && !display_name.trim().is_empty()
            && display_name.chars().count() <= 200
            && match email {
                Some(serde_json::Value::Null) => true,
                Some(serde_json::Value::String(value)) => value.chars().count() <= 254,
                _ => false,
            }
    })
}

fn valid_control_definition_list(payload: &serde_json::Value) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 1000 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else { return false; };
        if !has_exact_keys(item, &["id", "framework", "framework_version", "control_code", "title", "description"]) {
            return false;
        }
        let field = |key: &str| item.get(key).and_then(serde_json::Value::as_str);
        let (Some(id), Some(framework), Some(version), Some(code), Some(title), Some(description)) =
            (field("id"), field("framework"), field("framework_version"), field("control_code"), field("title"), field("description")) else {
                return false;
            };
        valid_uuid(id) && ids.insert(id)
            && !framework.trim().is_empty() && framework.chars().count() <= 80
            && !version.trim().is_empty() && version.chars().count() <= 40
            && !code.trim().is_empty() && code.chars().count() <= 80
            && !title.trim().is_empty() && title.chars().count() <= 300
            && description.chars().count() <= 5000
    })
}

fn valid_control_assessment_list(
    payload: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 500 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "tenant_id",
                "engagement_id",
                "scope_item_id",
                "control_definition_id",
                "framework",
                "framework_version",
                "control_code",
                "title",
                "maturity_level",
                "status",
                "assessor_user_id",
                "assigned_reviewer_user_id",
                "reviewer_user_id",
                "assessed_at",
                "review_status",
                "notes",
                "review_notes",
                "created_at",
            ],
        ) {
            return false;
        }
        let string = |key: &str| item.get(key).and_then(serde_json::Value::as_str);
        let optional_uuid = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_uuid))
        };
        let optional_timestamp = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_created_at))
        };
        let optional_text = |key: &str, max: usize| {
            item.get(key).is_some_and(|v| {
                v.is_null() || v.as_str().is_some_and(|s| s.chars().count() <= max)
            })
        };
        let Some(id) = string("id") else {
            return false;
        };
        let Some(item_tenant) = string("tenant_id") else {
            return false;
        };
        let Some(item_engagement) = string("engagement_id") else {
            return false;
        };
        let Some(framework) = string("framework") else {
            return false;
        };
        let Some(framework_version) = string("framework_version") else {
            return false;
        };
        let Some(control_code) = string("control_code") else {
            return false;
        };
        let Some(title) = string("title") else {
            return false;
        };
        let Some(status) = string("status") else {
            return false;
        };
        let Some(review_status) = string("review_status") else {
            return false;
        };
        let Some(created_at) = string("created_at") else {
            return false;
        };
        let maturity_ok = item.get("maturity_level").is_some_and(|value| {
            value.is_null() || value.as_i64().is_some_and(|level| (0..=5).contains(&level))
        });
        valid_uuid(id)
            && ids.insert(id)
            && item_tenant == tenant_id
            && item_engagement == engagement_id
            && valid_uuid(string("control_definition_id").unwrap_or_default())
            && optional_uuid("scope_item_id")
            && optional_uuid("assessor_user_id")
            && optional_uuid("assigned_reviewer_user_id")
            && optional_uuid("reviewer_user_id")
            && maturity_ok
            && !framework.trim().is_empty()
            && framework.chars().count() <= 80
            && !framework_version.trim().is_empty()
            && framework_version.chars().count() <= 40
            && !control_code.trim().is_empty()
            && control_code.chars().count() <= 80
            && !title.trim().is_empty()
            && title.chars().count() <= 300
            && matches!(
                status,
                "not_assessed"
                    | "in_progress"
                    | "needs_improvement"
                    | "meets_expectation"
                    | "out_of_scope"
            )
            && matches!(review_status, "pending" | "accepted" | "rejected")
            && optional_timestamp("assessed_at")
            && optional_text("notes", 5000)
            && optional_text("review_notes", 5000)
            && valid_created_at(created_at)
    })
}

fn valid_assignment_list(payload: &serde_json::Value) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 500 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "membership_id",
                "user_id",
                "email",
                "display_name",
                "assignment_role",
                "status",
                "assigned_at",
                "revoked_at",
            ],
        ) {
            return false;
        }
        let field = |key: &str| item.get(key).and_then(serde_json::Value::as_str);
        let (
            Some(id),
            Some(membership_id),
            Some(user_id),
            Some(role),
            Some(status),
            Some(assigned_at),
        ) = (
            field("id"),
            field("membership_id"),
            field("user_id"),
            field("assignment_role"),
            field("status"),
            field("assigned_at"),
        )
        else {
            return false;
        };
        let optional_text = |key: &str, max: usize| {
            item.get(key).is_some_and(|value| {
                value.is_null()
                    || value
                        .as_str()
                        .is_some_and(|text| text.chars().count() <= max)
            })
        };
        let optional_timestamp = |key: &str| {
            item.get(key).is_some_and(|value| {
                value.is_null() || value.as_str().is_some_and(valid_created_at)
            })
        };
        valid_uuid(id)
            && ids.insert(id)
            && valid_uuid(membership_id)
            && valid_uuid(user_id)
            && matches!(
                role,
                "engagement_manager" | "assessor" | "reviewer" | "client_viewer"
            )
            && matches!(status, "active" | "revoked")
            && valid_created_at(assigned_at)
            && optional_timestamp("revoked_at")
            && optional_text("email", 254)
            && optional_text("display_name", 200)
            && match (status, item.get("revoked_at")) {
                ("active", Some(serde_json::Value::Null)) => true,
                ("revoked", Some(serde_json::Value::String(value))) => valid_created_at(value),
                _ => false,
            }
    })
}

fn valid_evidence_filename(value: &str) -> bool {
    let filename = value.trim();
    !filename.is_empty()
        && filename.chars().count() <= 255
        && !filename.contains('/')
        && !filename.contains('\\')
        && !filename.chars().any(char::is_control)
}

fn valid_evidence_media_type(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "application/pdf"
            | "text/plain"
            | "text/csv"
            | "application/json"
            | "image/png"
            | "image/jpeg"
            | "image/webp"
            | "application/zip"
    )
}

fn valid_evidence_list(payload: &serde_json::Value) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 200 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "evidence_type",
                "original_filename",
                "media_type",
                "byte_size",
                "sensitivity",
                "verification_status",
                "upload_status",
                "scan_status",
                "control_assessment_id",
                "collected_at",
                "uploaded_at",
                "retention_until",
                "created_at",
            ],
        ) {
            return false;
        }
        let string = |key: &str| item.get(key).and_then(serde_json::Value::as_str);
        let optional_text = |key: &str, max: usize| {
            item.get(key).is_some_and(|value| {
                value.is_null()
                    || value
                        .as_str()
                        .is_some_and(|text| text.chars().count() <= max)
            })
        };
        let optional_timestamp = |key: &str| {
            item.get(key).is_some_and(|value| {
                value.is_null() || value.as_str().is_some_and(valid_created_at)
            })
        };
        let Some(id) = string("id") else {
            return false;
        };
        let Some(evidence_type) = string("evidence_type") else {
            return false;
        };
        let Some(sensitivity) = string("sensitivity") else {
            return false;
        };
        let Some(verification) = string("verification_status") else {
            return false;
        };
        let Some(upload) = string("upload_status") else {
            return false;
        };
        let Some(scan) = string("scan_status") else {
            return false;
        };
        let Some(created_at) = string("created_at") else {
            return false;
        };
        let byte_size_ok = item.get("byte_size").is_some_and(|value| {
            value.is_null()
                || value
                    .as_i64()
                    .is_some_and(|size| (1..=25_000_000).contains(&size))
        });
        let uploaded_at = item.get("uploaded_at");
        let upload_scan_state_consistent = match upload {
            "uploaded" | "quarantined" => {
                uploaded_at.is_some_and(|value| value.as_str().is_some_and(valid_created_at))
            }
            "available" => {
                scan == "clean"
                    && uploaded_at.is_some_and(|value| value.as_str().is_some_and(valid_created_at))
            }
            _ => true,
        } && (scan != "malicious" || matches!(upload, "quarantined" | "rejected"));
        valid_uuid(id)
            && ids.insert(id)
            && matches!(
                evidence_type,
                "configuration"
                    | "screenshot"
                    | "log_export"
                    | "policy_document"
                    | "interview_note"
                    | "other"
            )
            && matches!(sensitivity, "internal" | "confidential" | "restricted")
            && matches!(verification, "unverified" | "verified" | "rejected")
            && matches!(
                upload,
                "pending" | "uploaded" | "quarantined" | "available" | "rejected" | "expired"
            )
            && matches!(
                scan,
                "pending" | "clean" | "malicious" | "error" | "not_applicable"
            )
            && byte_size_ok
            && upload_scan_state_consistent
            && optional_text("original_filename", 255)
            && item.get("original_filename").is_some_and(|value| {
                value.is_null() || value.as_str().is_some_and(valid_evidence_filename)
            })
            && optional_text("media_type", 120)
            && item.get("media_type").is_some_and(|value| {
                value.is_null() || value.as_str().is_some_and(valid_evidence_media_type)
            })
            && optional_uuid_value(item.get("control_assessment_id"))
            && optional_timestamp("collected_at")
            && optional_timestamp("uploaded_at")
            && optional_timestamp("retention_until")
            && valid_created_at(created_at)
    })
}

fn optional_uuid_value(value: Option<&serde_json::Value>) -> bool {
    value.is_some_and(|value| value.is_null() || value.as_str().is_some_and(valid_uuid))
}

fn valid_finding_list(payload: &serde_json::Value, tenant_id: &str, engagement_id: &str) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 200 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "tenant_id",
                "engagement_id",
                "control_assessment_id",
                "title",
                "description",
                "severity",
                "status",
                "likelihood",
                "impact",
                "owner_user_id",
                "created_at",
            ],
        ) {
            return false;
        }
        let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(item_tenant) = item.get("tenant_id").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(item_engagement) = item
            .get("engagement_id")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(title) = item.get("title").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(description) = item.get("description").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(severity) = item.get("severity").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(status) = item.get("status").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let Some(created_at) = item.get("created_at").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let optional_uuid = |key: &str| {
            item.get(key)
                .is_some_and(|value| value.is_null() || value.as_str().is_some_and(valid_uuid))
        };
        let optional_score = |key: &str| {
            item.get(key).is_some_and(|value| {
                value.is_null() || value.as_i64().is_some_and(|score| (1..=5).contains(&score))
            })
        };
        valid_uuid(id)
            && ids.insert(id)
            && item_tenant == tenant_id
            && item_engagement == engagement_id
            && (1..=200).contains(&title.chars().count())
            && description.chars().count() <= 10_000
            && matches!(
                severity,
                "informational" | "low" | "moderate" | "high" | "critical"
            )
            && matches!(
                status,
                "open" | "accepted" | "in_remediation" | "resolved" | "closed"
            )
            && optional_uuid("control_assessment_id")
            && optional_uuid("owner_user_id")
            && optional_score("likelihood")
            && optional_score("impact")
            && valid_created_at(created_at)
    })
}

fn valid_remediation_list(payload: &serde_json::Value, tenant_id: &str, finding_id: &str) -> bool {
    let Some(object) = payload.as_object() else {
        return false;
    };
    if !has_exact_keys(object, &["items"]) {
        return false;
    }
    let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
        return false;
    };
    if items.len() > 200 {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    items.iter().all(|item| {
        let Some(item) = item.as_object() else {
            return false;
        };
        if !has_exact_keys(
            item,
            &[
                "id",
                "tenant_id",
                "finding_id",
                "description",
                "owner_user_id",
                "due_date",
                "status",
                "completed_at",
                "created_at",
            ],
        ) {
            return false;
        }
        let string = |key: &str| item.get(key).and_then(serde_json::Value::as_str);
        let Some(id) = string("id") else {
            return false;
        };
        let Some(item_tenant) = string("tenant_id") else {
            return false;
        };
        let Some(item_finding) = string("finding_id") else {
            return false;
        };
        let Some(description) = string("description") else {
            return false;
        };
        let Some(status) = string("status") else {
            return false;
        };
        let Some(created_at) = string("created_at") else {
            return false;
        };
        let optional_uuid = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_uuid))
        };
        let optional_date = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_iso_date))
        };
        let optional_timestamp = |key: &str| {
            item.get(key)
                .is_some_and(|v| v.is_null() || v.as_str().is_some_and(valid_created_at))
        };
        valid_uuid(id)
            && ids.insert(id)
            && item_tenant == tenant_id
            && item_finding == finding_id
            && (5..=5000).contains(&description.trim().encode_utf16().count())
            && matches!(
                status,
                "planned" | "in_progress" | "blocked" | "completed" | "cancelled"
            )
            && optional_uuid("owner_user_id")
            && optional_date("due_date")
            && optional_timestamp("completed_at")
            && valid_created_at(created_at)
    })
}

#[derive(Debug)]
struct InvalidUpstreamTarget;

/// Reject path encodings that can be interpreted differently by URL parsers,
/// reverse proxies, and upstream routers. Query strings are intentionally
/// excluded because their values are not part of the routing namespace.
fn has_ambiguous_path_encoding(path_and_query: &str) -> bool {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let bytes = path.as_bytes();
    if bytes.iter().any(|byte| *byte == b'\\' || *byte == 0) {
        return true;
    }
    bytes.windows(3).any(|window| {
        window[0] == b'%'
            && matches!(
                (
                    window[1].to_ascii_lowercase(),
                    window[2].to_ascii_lowercase()
                ),
                (b'2', b'f') | (b'5', b'c') | (b'0', b'0') | (b'2', b'5')
            )
    })
}

#[derive(Clone)]
pub struct BffState {
    client: Client,
    api_base: Url,
}
impl BffState {
    /// Ask the Rust API to resolve the browser session before rendering a
    /// protected portal page. The API remains the authority for session
    /// validity; the portal never trusts cookie presence alone.
    /// Resolve and validate the browser session and identity in one API request.
    /// The API remains authoritative for account state and tenant memberships.
    /// Unauthorized sessions return None; transport and contract failures remain errors.
    pub async fn portal_session_identity(
        &self,
        cookie: Option<&HeaderValue>,
    ) -> Result<Option<serde_json::Value>, ()> {
        let Some(cookie) = cookie else {
            return Ok(None);
        };
        let target = self.target("/api/v1/me").map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .send()
            .await
            .map_err(|_| ())?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Ok(None),
            StatusCode::OK => {}
            _ => return Err(()),
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 64 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 64 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let identity: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_identity_payload(&identity) {
            return Err(());
        }
        Ok(Some(identity))
    }

    pub async fn portal_session_is_valid(&self, cookie: Option<&HeaderValue>) -> Result<bool, ()> {
        let Some(cookie) = cookie else {
            return Ok(false);
        };
        let target = self.target("/api/v1/me").map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .send()
            .await
            .map_err(|_| ())?;
        match response.status() {
            StatusCode::OK => Ok(true),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Ok(false),
            _ => Err(()),
        }
    }

    /// Resolve an authenticated identity, treating unauthorized sessions as errors.
    pub async fn portal_identity(&self, cookie: &HeaderValue) -> Result<serde_json::Value, ()> {
        self.portal_session_identity(Some(cookie)).await?.ok_or(())
    }

    /// Fetch tenant-scoped engagement summaries. Membership is verified by the caller
    /// against the authenticated identity and enforced again by the API and PostgreSQL RLS.
    pub async fn portal_engagements(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/engagements");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 256 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 256 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_engagement_list(&payload) {
            return Err(());
        }
        Ok(payload)
    }

    /// Fetch a tenant-scoped audit page through the same-origin BFF.
    /// The API remains authoritative for reviewer/admin permissions and tenant isolation.
    pub async fn portal_audit_events(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/audit-events?limit=50");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 512 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 512 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !payload
            .get("items")
            .is_some_and(serde_json::Value::is_array)
            || !payload
                .get("page")
                .is_some_and(serde_json::Value::is_object)
        {
            return Err(());
        }
        Ok(payload)
    }

    /// Fetch one keyset-paginated tenant membership page through the authenticated BFF.
    /// The API enforces tenant-administrator authorization; exact fields are checked before rendering.
    pub async fn portal_members(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        cursor: Option<&str>,
        role: Option<&str>,
        status: Option<&str>,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/memberships");
        let target = self.target(&path).map_err(|_| ())?;
        if role.is_some_and(|value| {
            ![
                "tenant_administrator",
                "engagement_manager",
                "assessor",
                "reviewer",
                "client_viewer",
            ]
            .contains(&value)
        }) || status.is_some_and(|value| !["active", "suspended", "revoked"].contains(&value))
        {
            return Err(());
        }
        let mut request = self
            .client
            .get(target)
            .query(&[("limit", "50")])
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(cursor) = cursor {
            request = request.query(&[("cursor", cursor)]);
        }
        if let Some(role) = role {
            request = request.query(&[("role", role)]);
        }
        if let Some(status) = status {
            request = request.query(&[("status", status)]);
        }
        let response = request.send().await.map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 128 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 128 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let Some(object) = payload.as_object() else {
            return Err(());
        };
        if !has_exact_keys(object, &["items", "nextCursor"]) {
            return Err(());
        }
        let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
            return Err(());
        };
        if items.len() > 50 {
            return Err(());
        }
        let next_cursor = object.get("nextCursor").ok_or(())?;
        if !next_cursor.is_null() {
            let cursor = next_cursor.as_str().ok_or(())?;
            let Some((timestamp, id)) = cursor.split_once(',') else {
                return Err(());
            };
            if !valid_created_at(timestamp) || !valid_uuid(id) || cursor.matches(',').count() != 1 {
                return Err(());
            }
        }
        let mut ids = std::collections::HashSet::new();
        let valid_roles = [
            "tenant_administrator",
            "engagement_manager",
            "assessor",
            "reviewer",
            "client_viewer",
        ];
        let valid_statuses = ["active", "suspended", "revoked"];
        for item in items {
            let Some(item) = item.as_object() else {
                return Err(());
            };
            if !has_exact_keys(
                item,
                &[
                    "id",
                    "user_id",
                    "email",
                    "display_name",
                    "role",
                    "status",
                    "created_at",
                ],
            ) {
                return Err(());
            }
            let (Some(id), Some(user_id), Some(role), Some(status), Some(created_at)) = (
                item.get("id").and_then(serde_json::Value::as_str),
                item.get("user_id").and_then(serde_json::Value::as_str),
                item.get("role").and_then(serde_json::Value::as_str),
                item.get("status").and_then(serde_json::Value::as_str),
                item.get("created_at").and_then(serde_json::Value::as_str),
            ) else {
                return Err(());
            };
            if !valid_uuid(id)
                || !valid_uuid(user_id)
                || !ids.insert(id.to_owned())
                || !valid_roles.contains(&role)
                || !valid_statuses.contains(&status)
                || !valid_created_at(created_at)
                || !["email", "display_name"]
                    .iter()
                    .all(|key| item.get(*key).is_some_and(|v| v.is_null() || v.is_string()))
            {
                return Err(());
            }
        }
        Ok(payload)
    }

    /// Fetch report summaries for one tenant engagement through the authenticated BFF.
    /// Response fields are validated before they can reach server-rendered HTML.
    pub async fn portal_reports(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/reports");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 512 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 512 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let Some(object) = payload.as_object() else {
            return Err(());
        };
        if object.len() != 1 || !object.contains_key("items") {
            return Err(());
        }
        let Some(items) = object.get("items").and_then(serde_json::Value::as_array) else {
            return Err(());
        };
        if items.len() > 100 {
            return Err(());
        }
        let mut report_ids = std::collections::HashSet::new();
        let valid_optional = |item: &serde_json::Map<String, serde_json::Value>, key: &str| {
            item.get(key).is_some_and(|value| {
                value.is_null()
                    || value.as_str().is_some_and(|text| {
                        if key.ends_with("_by") {
                            valid_uuid(text)
                        } else {
                            valid_created_at(text)
                        }
                    })
            })
        };
        for item in items {
            let Some(item) = item.as_object() else {
                return Err(());
            };
            let expected = [
                "id",
                "engagement_id",
                "report_version",
                "status",
                "generated_by",
                "approved_by",
                "generated_at",
                "approved_at",
                "created_at",
            ];
            if item.len() != expected.len() || !expected.iter().all(|key| item.contains_key(*key)) {
                return Err(());
            }
            let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
                return Err(());
            };
            let Some(parent) = item
                .get("engagement_id")
                .and_then(serde_json::Value::as_str)
            else {
                return Err(());
            };
            let Some(version) = item
                .get("report_version")
                .and_then(serde_json::Value::as_i64)
            else {
                return Err(());
            };
            let Some(status) = item.get("status").and_then(serde_json::Value::as_str) else {
                return Err(());
            };
            let Some(created) = item.get("created_at").and_then(serde_json::Value::as_str) else {
                return Err(());
            };
            if !valid_uuid(id)
                || !report_ids.insert(id)
                || parent != engagement_id
                || version < 1
                || !matches!(
                    status,
                    "draft" | "in_review" | "approved" | "rejected" | "published"
                )
                || !valid_created_at(created)
                || !valid_optional(item, "generated_by")
                || !valid_optional(item, "approved_by")
                || !valid_optional(item, "generated_at")
                || !valid_optional(item, "approved_at")
            {
                return Err(());
            }
        }
        Ok(payload)
    }

    pub async fn portal_findings(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/findings");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 1024 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 1024 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_finding_list(&payload, tenant_id, engagement_id) {
            return Err(());
        }
        Ok(payload)
    }

    pub async fn portal_remediation_actions(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        finding_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(finding_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/findings/{finding_id}/remediation-actions");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 1024 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 1024 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_remediation_list(&payload, tenant_id, finding_id) {
            return Err(());
        }
        Ok(payload)
    }

    /// Fetch a bounded assignment list for one tenant engagement. The API independently
    /// enforces engagement-manager authorization and PostgreSQL RLS.
    pub async fn portal_assignments(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/assignments");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 512 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 512 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_assignment_list(&payload) {
            return Err(());
        }
        Ok(payload)
    }

    pub async fn portal_evidence(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/evidence");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 1024 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 1024 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_evidence_list(&payload) {
            return Err(());
        }
        Ok(payload)
    }

    pub async fn portal_control_definitions(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) {
            return Err(());
        }
        let path = format!("/api/v1/tenants/{tenant_id}/control-definitions");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 512 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 512 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_control_definition_list(&payload) {
            return Err(());
        }
        Ok(payload)
    }

    pub async fn portal_control_reviewers(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path =
            format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-reviewers");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 128 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 128 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_control_reviewer_list(&payload) {
            return Err(());
        }
        Ok(payload)
    }

    pub async fn portal_control_assessments(
        &self,
        cookie: &HeaderValue,
        tenant_id: &str,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ()> {
        if !valid_uuid(tenant_id) || !valid_uuid(engagement_id) {
            return Err(());
        }
        let path =
            format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments");
        let target = self.target(&path).map_err(|_| ())?;
        let response = self
            .client
            .get(target)
            .header(reqwest::header::COOKIE, cookie.as_bytes())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| ())?;
        if response.status() != StatusCode::OK {
            return Err(());
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
            return Err(());
        }
        let Some(length) = response.content_length() else {
            return Err(());
        };
        if length > 1024 * 1024 {
            return Err(());
        }
        let bytes = response.bytes().await.map_err(|_| ())?;
        if bytes.len() > 1024 * 1024 || bytes.len() as u64 != length {
            return Err(());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        if !valid_control_assessment_list(&payload, tenant_id, engagement_id) {
            return Err(());
        }
        Ok(payload)
    }

    pub fn new(api_base: Url) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { client, api_base })
    }

    fn target(&self, path_and_query: &str) -> Result<Url, InvalidUpstreamTarget> {
        if has_ambiguous_path_encoding(path_and_query) {
            return Err(InvalidUpstreamTarget);
        }
        let target = self
            .api_base
            .join(path_and_query)
            .map_err(|_| InvalidUpstreamTarget)?;
        let allowed_path = target.path().starts_with("/api/v1/")
            || matches!(
                target.path(),
                "/auth/entra/start" | "/auth/entra/callback" | "/auth/entra/logout"
            );
        if !allowed_path
            || target.scheme() != self.api_base.scheme()
            || target.host_str() != self.api_base.host_str()
            || target.port_or_known_default() != self.api_base.port_or_known_default()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            return Err(InvalidUpstreamTarget);
        }
        Ok(target)
    }
}

fn route_method_allowed(path: &str, method: &Method) -> bool {
    match path {
        "/auth/entra/start" | "/auth/entra/callback" => method.as_str() == "GET",
        "/auth/entra/logout" => method.as_str() == "POST",
        path if path.starts_with("/api/v1/") => {
            matches!(method.as_str(), "GET" | "POST" | "PATCH" | "PUT" | "DELETE")
        }
        _ => false,
    }
}

fn copy_request_headers(source: &HeaderMap, target: &mut reqwest::header::HeaderMap) {
    for name in [COOKIE, ORIGIN, ACCEPT, CONTENT_TYPE, AUTHORIZATION, CSRF] {
        for value in source.get_all(&name).iter() {
            target.append(name.clone(), value.clone());
        }
    }
}

fn is_pdf_download_path(path: &str) -> Option<&str> {
    let segments = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    match segments.as_slice() {
        [
            "api",
            "v1",
            "tenants",
            tenant_id,
            "reports",
            report_id,
            "pdf",
        ] if valid_uuid(tenant_id) && valid_uuid(report_id) => Some(report_id),
        _ => None,
    }
}

fn valid_pdf_download_headers(path: &str, headers: &HeaderMap) -> bool {
    let Some(report_id) = is_pdf_download_path(path) else {
        return true;
    };
    let content_type_ok = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/pdf"));
    let expected_filename = format!("global-line-assessment-{report_id}.pdf");
    let expected_disposition = format!("attachment; filename={expected_filename:?}");
    let disposition_ok = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected_disposition);
    content_type_ok && disposition_ok
}

fn valid_pdf_download_body(path: &str, body: &[u8]) -> bool {
    is_pdf_download_path(path).is_none() || body.starts_with(b"%PDF-")
}

fn copy_response_headers(source: &reqwest::header::HeaderMap, target: &mut HeaderMap) {
    for name in [
        LOCATION,
        CONTENT_TYPE,
        CONTENT_DISPOSITION,
        CACHE_CONTROL,
        RETRY_AFTER,
        WWW_AUTHENTICATE,
    ] {
        for value in source.get_all(&name).iter() {
            target.append(name.clone(), value.clone());
        }
    }
    // Keep Set-Cookie values separate; joining them would corrupt cookie attributes.
    for value in source.get_all(SET_COOKIE).iter() {
        target.append(SET_COOKIE, value.clone());
    }
}

pub async fn proxy(request: Request<Body>, state: BffState) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if !route_method_allowed(&path, &method) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    if !(path.starts_with("/auth/entra/") || path.starts_with("/api/v1/")) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let target = match state.target(path_and_query) {
        Ok(url) => url,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, REQUEST_LIMIT).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let mut upstream = state.client.request(method, target);
    let mut headers = reqwest::header::HeaderMap::new();
    copy_request_headers(&parts.headers, &mut headers);
    upstream = upstream.headers(headers);
    if !body.is_empty() {
        upstream = upstream.body(body);
    }

    let response = match upstream.send().await {
        Ok(response) => response,
        Err(_) => {
            return (StatusCode::BAD_GATEWAY, "Upstream service unavailable.").into_response();
        }
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response_headers = HeaderMap::new();
    copy_response_headers(response.headers(), &mut response_headers);
    if status.is_server_error() {
        response_headers.remove(CONTENT_TYPE);
        response_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        let mut output = Response::new(Body::from("Upstream service failed."));
        *output.status_mut() = status;
        *output.headers_mut() = response_headers;
        return output;
    }

    // OIDC redirects and bodyless statuses are relayed without reading a body.
    if status.is_redirection()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        let mut output = Response::new(Body::empty());
        *output.status_mut() = status;
        *output.headers_mut() = response_headers;
        return output;
    }

    if !valid_pdf_download_headers(&path, &response_headers) {
        tracing::warn!(
            path = %path,
            "upstream PDF response headers failed the portal contract"
        );
        return StatusCode::BAD_GATEWAY.into_response();
    }
    if is_pdf_download_path(&path).is_some() {
        response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
        response_headers.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
    }

    let Some(declared_length) = response.content_length() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if declared_length > RESPONSE_LIMIT as u64 {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let response_body = match response.bytes().await {
        Ok(bytes) if bytes.len() <= RESPONSE_LIMIT && declared_length == bytes.len() as u64 => {
            bytes
        }
        _ => return StatusCode::BAD_GATEWAY.into_response(),
    };
    if !valid_pdf_download_body(&path, &response_body) {
        tracing::warn!(path = %path, "upstream PDF response body failed the file signature check");
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let mut output = Response::new(Body::from(response_body));
    *output.status_mut() = status;
    *output.headers_mut() = response_headers;
    output
}

pub async fn entra_start(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn entra_callback(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn entra_logout(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn api_request(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence_fixture() -> serde_json::Value {
        serde_json::json!({"items":[{
            "id":"88888888-8888-4888-8888-888888888888",
            "evidence_type":"screenshot",
            "original_filename":"network.png",
            "media_type":"image/png",
            "byte_size":1024,
            "sensitivity":"confidential",
            "verification_status":"unverified",
            "upload_status":"quarantined",
            "scan_status":"pending",
            "control_assessment_id":null,
            "collected_at":null,
            "uploaded_at":"2026-01-01T12:30:45.123456Z",
            "retention_until":null,
            "created_at":"2026-01-01T12:30:45.123456Z"
        }]})
    }

    #[test]
    fn pdf_download_path_requires_exact_tenant_and_report_uuid_route() {
        assert_eq!(
            is_pdf_download_path(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/pdf"
            ),
            Some("44444444-4444-4444-8444-444444444444")
        );
        assert!(
            is_pdf_download_path(
                "/api/v1/tenants/not-a-uuid/reports/44444444-4444-4444-8444-444444444444/pdf"
            )
            .is_none()
        );
        assert!(is_pdf_download_path(
            "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/preview"
        ).is_none());
        assert!(is_pdf_download_path(
            "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/pdf/extra"
        ).is_none());
    }

    #[test]
    fn pdf_download_requires_pdf_media_type_and_exact_safe_attachment_name() {
        let path = "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/pdf";
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/pdf"));
        let disposition = format!(
            "attachment; filename={:?}",
            "global-line-assessment-44444444-4444-4444-8444-444444444444.pdf"
        );
        headers.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_str(&disposition).unwrap(),
        );
        assert!(valid_pdf_download_headers(path, &headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert!(!valid_pdf_download_headers(path, &headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/pdf"));
        headers.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=unsafe.pdf"),
        );
        assert!(!valid_pdf_download_headers(path, &headers));
        assert!(valid_pdf_download_headers(
            "/api/v1/tenants/x/engagements",
            &HeaderMap::new()
        ));
    }

    #[test]
    fn pdf_download_rejects_non_pdf_body_signatures_without_affecting_other_routes() {
        let path = "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/pdf";
        assert!(valid_pdf_download_body(path, b"%PDF-1.7\\n"));
        assert!(!valid_pdf_download_body(path, b"<html>not a PDF</html>"));
        assert!(!valid_pdf_download_body(path, b""));
        assert!(valid_pdf_download_body(
            "/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports",
            b"{}"
        ));
    }

    #[test]
    fn evidence_metadata_contract_accepts_safe_records_and_empty_lists() {
        assert!(valid_evidence_list(&evidence_fixture()));
        assert!(valid_evidence_list(&serde_json::json!({"items":[]})));
    }

    #[test]
    fn evidence_metadata_contract_rejects_unknown_fields_duplicate_ids_and_invalid_states() {
        let mut extra = evidence_fixture();
        extra["items"][0]["storage_object_key"] = serde_json::json!("private/key");
        assert!(!valid_evidence_list(&extra));
        let mut invalid_scan = evidence_fixture();
        invalid_scan["items"][0]["scan_status"] = serde_json::json!("not_scanned");
        assert!(!valid_evidence_list(&invalid_scan));
        let mut duplicate = evidence_fixture();
        let item = duplicate["items"][0].clone();
        duplicate["items"].as_array_mut().unwrap().push(item);
        assert!(!valid_evidence_list(&duplicate));
        let mut invalid_size = evidence_fixture();
        invalid_size["items"][0]["byte_size"] = serde_json::json!(25_000_001);
        assert!(!valid_evidence_list(&invalid_size));
    }

    #[test]
    fn evidence_sensitivity_allowlist_matches_backend_create_contract() {
        for accepted in ["internal", "confidential", "restricted"] {
            let mut payload = evidence_fixture();
            payload["items"][0]["sensitivity"] = serde_json::json!(accepted);
            assert!(valid_evidence_list(&payload), "accepted sensitivity: {accepted}");
        }

        let mut public = evidence_fixture();
        public["items"][0]["sensitivity"] = serde_json::json!("public");
        assert!(!valid_evidence_list(&public), "public sensitivity is not accepted by create API");

        for invalid in ["", "secret", "Restricted"] {
            let mut payload = evidence_fixture();
            payload["items"][0]["sensitivity"] = serde_json::json!(invalid);
            assert!(!valid_evidence_list(&payload), "invalid sensitivity: {invalid}");
        }
    }

    #[test]
    fn evidence_byte_size_bounds_match_backend_create_contract() {
        for accepted in [1_i64, 25_000_000_i64] {
            let mut payload = evidence_fixture();
            payload["items"][0]["byte_size"] = serde_json::json!(accepted);
            assert!(valid_evidence_list(&payload), "accepted byte size: {accepted}");
        }

        for rejected in [0_i64, -1_i64, 25_000_001_i64] {
            let mut payload = evidence_fixture();
            payload["items"][0]["byte_size"] = serde_json::json!(rejected);
            assert!(!valid_evidence_list(&payload), "rejected byte size: {rejected}");
        }
    }

    #[test]
    fn evidence_filename_limit_matches_backend_trimmed_unicode_semantics() {
        let mut accepted = evidence_fixture();
        accepted["items"][0]["original_filename"] =
            serde_json::json!(format!(" {} ", "ع".repeat(255)));
        assert!(valid_evidence_list(&accepted));

        let mut rejected = evidence_fixture();
        rejected["items"][0]["original_filename"] = serde_json::json!("ع".repeat(256));
        assert!(!valid_evidence_list(&rejected));
    }

    #[test]
    fn evidence_metadata_contract_rejects_unsafe_filenames_and_media_types() {
        let mut empty_filename = evidence_fixture();
        empty_filename["items"][0]["original_filename"] = serde_json::json!("  ");
        assert!(!valid_evidence_list(&empty_filename));

        let mut path_filename = evidence_fixture();
        path_filename["items"][0]["original_filename"] = serde_json::json!("../private.png");
        assert!(!valid_evidence_list(&path_filename));

        let mut windows_path_filename = evidence_fixture();
        windows_path_filename["items"][0]["original_filename"] = serde_json::json!("..\\\\private.png");
        assert!(!valid_evidence_list(&windows_path_filename));

        let mut control_character_filename = evidence_fixture();
        control_character_filename["items"][0]["original_filename"] = serde_json::json!("image\\n.png");
        assert!(!valid_evidence_list(&control_character_filename));

        let mut unsupported_media_type = evidence_fixture();
        unsupported_media_type["items"][0]["media_type"] = serde_json::json!("text/html");
        assert!(!valid_evidence_list(&unsupported_media_type));

        let mut mixed_case_media_type = evidence_fixture();
        mixed_case_media_type["items"][0]["media_type"] = serde_json::json!("Image/PNG");
        assert!(valid_evidence_list(&mixed_case_media_type));
    }

    #[test]
    fn evidence_metadata_contract_enforces_database_lifecycle_invariants() {
        let mut missing_upload_timestamp = evidence_fixture();
        missing_upload_timestamp["items"][0]["uploaded_at"] = serde_json::Value::Null;
        assert!(!valid_evidence_list(&missing_upload_timestamp));

        let mut available_without_clean_scan = evidence_fixture();
        available_without_clean_scan["items"][0]["upload_status"] = serde_json::json!("available");
        available_without_clean_scan["items"][0]["scan_status"] = serde_json::json!("pending");
        assert!(!valid_evidence_list(&available_without_clean_scan));

        let mut available_without_timestamp = evidence_fixture();
        available_without_timestamp["items"][0]["upload_status"] = serde_json::json!("available");
        available_without_timestamp["items"][0]["scan_status"] = serde_json::json!("clean");
        available_without_timestamp["items"][0]["uploaded_at"] = serde_json::Value::Null;
        assert!(!valid_evidence_list(&available_without_timestamp));

        let mut malicious_available = evidence_fixture();
        malicious_available["items"][0]["upload_status"] = serde_json::json!("available");
        malicious_available["items"][0]["scan_status"] = serde_json::json!("malicious");
        assert!(!valid_evidence_list(&malicious_available));

        let mut malicious_uploaded = evidence_fixture();
        malicious_uploaded["items"][0]["upload_status"] = serde_json::json!("uploaded");
        malicious_uploaded["items"][0]["scan_status"] = serde_json::json!("malicious");
        assert!(!valid_evidence_list(&malicious_uploaded));

        let mut malicious_quarantined = evidence_fixture();
        malicious_quarantined["items"][0]["upload_status"] = serde_json::json!("quarantined");
        malicious_quarantined["items"][0]["scan_status"] = serde_json::json!("malicious");
        assert!(valid_evidence_list(&malicious_quarantined));

        let mut clean_available = evidence_fixture();
        clean_available["items"][0]["upload_status"] = serde_json::json!("available");
        clean_available["items"][0]["scan_status"] = serde_json::json!("clean");
        assert!(valid_evidence_list(&clean_available));
    }

    #[test]
    fn evidence_metadata_contract_rejects_malformed_identifiers_timestamps_and_bounds() {
        let mut malformed_control_id = evidence_fixture();
        malformed_control_id["items"][0]["control_assessment_id"] = serde_json::json!("not-a-uuid");
        assert!(!valid_evidence_list(&malformed_control_id));

        let mut invalid_timestamp = evidence_fixture();
        invalid_timestamp["items"][0]["uploaded_at"] = serde_json::json!("not-a-timestamp");
        assert!(!valid_evidence_list(&invalid_timestamp));

        let mut invalid_created_at = evidence_fixture();
        invalid_created_at["items"][0]["created_at"] = serde_json::json!("not-a-timestamp");
        assert!(!valid_evidence_list(&invalid_created_at));

        let mut oversized_filename = evidence_fixture();
        oversized_filename["items"][0]["original_filename"] = serde_json::json!("x".repeat(256));
        assert!(!valid_evidence_list(&oversized_filename));

        let mut negative_size = evidence_fixture();
        negative_size["items"][0]["byte_size"] = serde_json::json!(-1);
        assert!(!valid_evidence_list(&negative_size));

        let mut oversized_list = serde_json::json!({"items":[]});
        for _ in 0..=200 {
            oversized_list["items"]
                .as_array_mut()
                .expect("items is an array")
                .push(evidence_fixture()["items"][0].clone());
        }
        assert!(!valid_evidence_list(&oversized_list));
    }

    fn control_assessment_fixture() -> serde_json::Value {
        serde_json::json!({"items":[{
            "id":"55555555-5555-4555-8555-555555555555",
            "tenant_id":"22222222-2222-4222-8222-222222222222",
            "engagement_id":"33333333-3333-4333-8333-333333333333",
            "scope_item_id":null,
            "control_definition_id":"66666666-6666-4666-8666-666666666666",
            "framework":"ISO27001",
            "framework_version":"2022",
            "control_code":"A.5.1",
            "title":"Policies for information security",
            "maturity_level":3,
            "status":"in_progress",
            "assessor_user_id":"11111111-1111-4111-8111-111111111111",
            "assigned_reviewer_user_id":"77777777-7777-4777-8777-777777777777",
            "reviewer_user_id":null,
            "assessed_at":null,
            "review_status":"pending",
            "notes":"Evidence reviewed",
            "review_notes":null,
            "created_at":"2026-01-01T12:30:45.123456Z"
        }]})
    }

    async fn mock_control_definitions(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = serde_json::json!({"items":[{
            "id":"66666666-6666-4666-8666-666666666666",
            "framework":"ISO27001","framework_version":"2022","control_code":"A.5.1",
            "title":"Security policy","description":"Define and approve policy."
        }]})
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_control_definitions_use_authenticated_tenant_scoped_bff_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/control-definitions",
                get(mock_control_definitions),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        let payload = state
            .portal_control_definitions(&cookie, "22222222-2222-4222-8222-222222222222")
            .await
            .unwrap();
        assert_eq!(payload["items"][0]["control_code"], "A.5.1");
        assert_eq!(payload["items"][0]["title"], "Security policy");
        assert!(
            state
                .portal_control_definitions(&cookie, "../invalid")
                .await
                .is_err()
        );
        server.abort();
    }

    async fn mock_control_reviewers(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = serde_json::json!({"items":[{
            "user_id":"77777777-7777-4777-8777-777777777777",
            "display_name":"Review Member",
            "email":"reviewer@example.invalid"
        }]})
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_control_reviewers_uses_authenticated_engagement_scoped_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/control-reviewers",
                get(mock_control_reviewers),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        let payload = state
            .portal_control_reviewers(
                &cookie,
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
            )
            .await
            .unwrap();
        assert_eq!(payload["items"][0]["display_name"], "Review Member");
        assert_eq!(
            payload["items"][0]["user_id"],
            "77777777-7777-4777-8777-777777777777"
        );
        assert!(
            state
                .portal_control_reviewers(
                    &cookie,
                    "../invalid",
                    "33333333-3333-4333-8333-333333333333"
                )
                .await
                .is_err()
        );
        server.abort();
    }

    #[test]
    fn control_reviewer_contract_is_strict_bounded_and_rejects_duplicates() {
        let valid = serde_json::json!({"items":[{
            "user_id":"77777777-7777-4777-8777-777777777777",
            "display_name":"Review Member",
            "email":"reviewer@example.invalid"
        }]});
        assert!(valid_control_reviewer_list(&valid));
        assert!(valid_control_reviewer_list(
            &serde_json::json!({"items":[]})
        ));
        let mut extra = valid.clone();
        extra["items"][0]["role"] = serde_json::json!("reviewer");
        assert!(!valid_control_reviewer_list(&extra));
        let mut duplicate = valid.clone();
        duplicate["items"]
            .as_array_mut()
            .unwrap()
            .push(valid["items"][0].clone());
        assert!(!valid_control_reviewer_list(&duplicate));
        let mut invalid_id = valid.clone();
        invalid_id["items"][0]["user_id"] = serde_json::json!("invalid");
        assert!(!valid_control_reviewer_list(&invalid_id));
        let mut invalid_email = valid.clone();
        invalid_email["items"][0]["email"] = serde_json::json!(42);
        assert!(!valid_control_reviewer_list(&invalid_email));
        let oversized = serde_json::json!({"items":vec![valid["items"][0].clone();201]});
        assert!(!valid_control_reviewer_list(&oversized));
    }

    #[test]
    fn control_definition_contract_is_strict_bounded_and_rejects_duplicate_ids() {
        let valid = serde_json::json!({"items":[{
            "id":"66666666-6666-4666-8666-666666666666",
            "framework":"ISO27001","framework_version":"2022","control_code":"A.5.1",
            "title":"Security policy","description":"Define and approve policy."
        }]});
        assert!(valid_control_definition_list(&valid));
        assert!(valid_control_definition_list(
            &serde_json::json!({"items":[]})
        ));
        let mut extra = valid.clone();
        extra["items"][0]["internal_notes"] = serde_json::json!("not public");
        assert!(!valid_control_definition_list(&extra));
        let mut duplicate = valid.clone();
        duplicate["items"]
            .as_array_mut()
            .unwrap()
            .push(valid["items"][0].clone());
        assert!(!valid_control_definition_list(&duplicate));
        let mut malformed = valid.clone();
        malformed["items"][0]["id"] = serde_json::json!("invalid");
        assert!(!valid_control_definition_list(&malformed));
        let oversized = serde_json::json!({"items":vec![valid["items"][0].clone();1001]});
        assert!(!valid_control_definition_list(&oversized));
    }

    #[test]
    fn control_assessment_payload_accepts_exact_tenant_scoped_contract() {
        assert!(valid_control_assessment_list(
            &control_assessment_fixture(),
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        assert!(valid_control_assessment_list(
            &serde_json::json!({"items":[]}),
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
    }

    #[test]
    fn control_assessment_payload_rejects_missing_required_ids_duplicates_and_oversized_lists() {
        let mut missing_definition = control_assessment_fixture();
        missing_definition["items"][0]["control_definition_id"] = serde_json::Value::Null;
        assert!(!valid_control_assessment_list(
            &missing_definition,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        let mut duplicate = control_assessment_fixture();
        let item = duplicate["items"][0].clone();
        duplicate["items"].as_array_mut().unwrap().push(item);
        assert!(!valid_control_assessment_list(
            &duplicate,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        let item = control_assessment_fixture()["items"][0].clone();
        let oversized = serde_json::json!({"items": vec![item; 501]});
        assert!(!valid_control_assessment_list(
            &oversized,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
    }

    #[test]
    fn control_assessment_payload_rejects_cross_scope_invalid_state_and_extra_fields() {
        let mut cross_tenant = control_assessment_fixture();
        cross_tenant["items"][0]["tenant_id"] =
            serde_json::json!("44444444-4444-4444-8444-444444444444");
        assert!(!valid_control_assessment_list(
            &cross_tenant,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        let mut invalid_maturity = control_assessment_fixture();
        invalid_maturity["items"][0]["maturity_level"] = serde_json::json!(9);
        assert!(!valid_control_assessment_list(
            &invalid_maturity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        let mut extra = control_assessment_fixture();
        extra["items"][0]["private_storage_key"] = serde_json::json!("must-not-pass");
        assert!(!valid_control_assessment_list(
            &extra,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
    }

    fn finding_fixture() -> serde_json::Value {
        serde_json::json!({"items":[{
            "id":"55555555-5555-4555-8555-555555555555",
            "tenant_id":"22222222-2222-4222-8222-222222222222",
            "engagement_id":"33333333-3333-4333-8333-333333333333",
            "control_assessment_id":null,
            "title":"Unpatched server software",
            "description":"A supported security update is not installed.",
            "severity":"high",
            "status":"open",
            "likelihood":3,
            "impact":4,
            "owner_user_id":null,
            "created_at":"2026-01-01T12:30:45.123456Z"
        }]})
    }

    #[test]
    fn finding_payload_requires_exact_tenant_scoped_contract() {
        let payload = finding_fixture();
        assert!(valid_finding_list(
            &payload,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
        assert!(valid_finding_list(
            &serde_json::json!({"items":[]}),
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
    }

    #[test]
    fn finding_payload_rejects_cross_tenant_duplicate_and_invalid_values() {
        let mut cross_tenant = finding_fixture();
        cross_tenant["items"][0]["tenant_id"] =
            serde_json::json!("44444444-4444-4444-8444-444444444444");
        assert!(!valid_finding_list(
            &cross_tenant,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));

        let mut invalid_severity = finding_fixture();
        invalid_severity["items"][0]["severity"] = serde_json::json!("emergency");
        assert!(!valid_finding_list(
            &invalid_severity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));

        let mut invalid_score = finding_fixture();
        invalid_score["items"][0]["likelihood"] = serde_json::json!(9);
        assert!(!valid_finding_list(
            &invalid_score,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));

        let mut duplicate = finding_fixture();
        let item = duplicate["items"][0].clone();
        duplicate["items"].as_array_mut().unwrap().push(item);
        assert!(!valid_finding_list(
            &duplicate,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ));
    }

    #[test]
    fn engagement_response_validation_contract_is_bounded_and_tenant_ids_are_uuids() {
        assert!(valid_uuid("11111111-1111-4111-8111-111111111111"));
        assert!(!valid_uuid("not-a-uuid"));
    }

    fn engagement_fixture() -> serde_json::Value {
        serde_json::json!({"items":[{
            "id":"33333333-3333-4333-8333-333333333333",
            "name":"Annual security assessment","status":"active",
            "start_date":"2026-01-01","end_date":"2026-12-31",
            "created_at":"2026-01-01T12:30:45.123456Z"
        }]})
    }
    #[test]
    fn engagement_payload_accepts_valid_contract_and_empty_lists() {
        assert!(valid_engagement_list(&engagement_fixture()));
        assert!(valid_engagement_list(&serde_json::json!({"items":[]})));
    }
    #[test]
    fn engagement_payload_rejects_duplicate_ids_invalid_dates_and_reversed_ranges() {
        let mut duplicate = engagement_fixture();
        let item = duplicate["items"][0].clone();
        duplicate["items"].as_array_mut().unwrap().push(item);
        assert!(!valid_engagement_list(&duplicate));
        let mut invalid = engagement_fixture();
        invalid["items"][0]["start_date"] = serde_json::json!("2025-02-29");
        assert!(!valid_engagement_list(&invalid));
        let mut reversed = engagement_fixture();
        reversed["items"][0]["start_date"] = serde_json::json!("2027-01-01");
        assert!(!valid_engagement_list(&reversed));
    }
    #[test]
    fn engagement_payload_rejects_unknown_fields_bad_timestamps_and_oversized_lists() {
        let mut extra = engagement_fixture();
        extra["unexpected"] = serde_json::json!(true);
        assert!(!valid_engagement_list(&extra));
        let mut bad_time = engagement_fixture();
        bad_time["items"][0]["created_at"] = serde_json::json!("yesterday");
        assert!(!valid_engagement_list(&bad_time));
        for invalid_status in ["pending", "published", "ACTIVE", "", "suspended"] {
            let mut invalid = engagement_fixture();
            invalid["items"][0]["status"] = serde_json::json!(invalid_status);
            assert!(
                !valid_engagement_list(&invalid),
                "accepted unsupported engagement status: {invalid_status}"
            );
        }
        let item = engagement_fixture()["items"][0].clone();
        let many = serde_json::json!({"items":vec![item;101]});
        assert!(!valid_engagement_list(&many));
    }
    use axum::{Router, routing::get};
    use tokio::net::TcpListener;

    async fn mock_identity_response() -> Response {
        let body = r#"{"user":{"id":"11111111-1111-4111-8111-111111111111","email":"admin@example.org","displayName":"Portal Admin"},"memberships":[{"tenantId":"22222222-2222-4222-8222-222222222222","tenantName":"Example Tenant","role":"tenant_administrator"}]}"#;
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_identity_loads_api_authoritative_user_and_memberships() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/me", get(mock_identity_response));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid-session");
        let identity = state.portal_identity(&cookie).await.unwrap();
        assert_eq!(identity["user"]["displayName"], "Portal Admin");
        assert_eq!(identity["memberships"][0]["tenantName"], "Example Tenant");
        assert_eq!(identity["memberships"][0]["role"], "tenant_administrator");
        server.abort();
    }

    async fn mock_invalid_identity_response() -> Response {
        let body = r#"{"user":[],"memberships":{}}"#;
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn mock_identity_response_with_wrong_content_type() -> Response {
        let body = r#"{"user":{"id":"11111111-1111-4111-8111-111111111111","email":null,"displayName":null},"memberships":[]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_identity_rejects_non_json_content_type() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/me",
                get(mock_identity_response_with_wrong_content_type),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid-session");
        assert!(state.portal_identity(&cookie).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn portal_identity_rejects_invalid_api_shape() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/me", get(mock_invalid_identity_response));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid-session");
        assert!(state.portal_identity(&cookie).await.is_err());
        server.abort();
    }

    #[test]
    fn target_cannot_be_redirected_to_another_origin() {
        let state = BffState::new(Url::parse("https://api.example.org/").unwrap()).unwrap();
        assert!(state.target("/api/v1/me").is_ok());
        assert!(state.target("https://attacker.example/api/v1/me").is_err());
        assert!(state.target("//attacker.example/api/v1/me").is_err());
        // URL parsers normalize dot segments. Re-check the normalized path so a
        // crafted /api/v1/ path cannot escape the BFF's API-only route boundary.
        assert!(state.target("/api/v1/../admin").is_err());
        assert!(state.target("/api/v1/%2e%2e/admin").is_err());
        assert!(state.target("/auth/entra/unlisted").is_err());
    }

    #[test]
    fn ambiguous_encoded_path_separators_and_double_encoding_are_rejected() {
        let state = BffState::new(Url::parse("https://api.example.org/").unwrap()).unwrap();
        for path in [
            "/api/v1/items%2fadmin",
            "/api/v1/items%2Fadmin",
            "/api/v1/items%5cadmin",
            "/api/v1/items%00admin",
            "/api/v1/items%252fadmin",
            "/api/v1/items%255cadmin",
            "/api/v1/items\\admin",
            "/api/v1/items\\0admin",
        ] {
            assert!(
                state.target(path).is_err(),
                "accepted ambiguous path: {path}"
            );
        }
        // Encoded values in the query do not alter the upstream route.
        assert!(state.target("/api/v1/search?q=%2fvalue").is_ok());
    }

    #[test]
    fn authentication_routes_enforce_protocol_methods() {
        assert!(route_method_allowed("/auth/entra/start", &Method::GET));
        assert!(!route_method_allowed("/auth/entra/start", &Method::POST));
        assert!(route_method_allowed("/auth/entra/callback", &Method::GET));
        assert!(!route_method_allowed("/auth/entra/callback", &Method::POST));
        assert!(route_method_allowed("/auth/entra/logout", &Method::POST));
        assert!(!route_method_allowed("/auth/entra/logout", &Method::GET));
        assert!(!route_method_allowed("/auth/entra/admin", &Method::GET));
        assert!(route_method_allowed("/api/v1/me", &Method::GET));
        assert!(!route_method_allowed("/api/v1/me", &Method::TRACE));
    }

    #[test]
    fn response_cookie_headers_remain_separate() {
        let mut source = reqwest::header::HeaderMap::new();
        source.append(
            SET_COOKIE,
            HeaderValue::from_static("__Host-a=one; Secure; HttpOnly"),
        );
        source.append(SET_COOKIE, HeaderValue::from_static("__Host-b=two; Secure"));
        let mut target = HeaderMap::new();
        copy_response_headers(&source, &mut target);
        assert_eq!(target.get_all(SET_COOKIE).iter().count(), 2);
    }

    #[test]
    fn identity_payload_requires_uuid_user_and_tenant_identifiers() {
        let invalid_user = serde_json::json!({
            "user": {"id": "not-a-uuid", "email": null, "displayName": null},
            "memberships": []
        });
        assert!(!valid_identity_payload(&invalid_user));

        let invalid_tenant = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": null
            },
            "memberships": [{
                "tenantId": "not-a-uuid",
                "tenantName": "Example tenant",
                "role": "assessor"
            }]
        });
        assert!(!valid_identity_payload(&invalid_tenant));
    }

    #[test]
    fn identity_payload_rejects_unexpected_fields_at_every_level() {
        let valid = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": null
            },
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example tenant",
                "role": "assessor"
            }]
        });
        assert!(valid_identity_payload(&valid));

        let mut extra_top_level = valid.clone();
        extra_top_level["debug"] = serde_json::json!(true);
        assert!(!valid_identity_payload(&extra_top_level));

        let mut extra_user_field = valid.clone();
        extra_user_field["user"]["isAdmin"] = serde_json::json!(true);
        assert!(!valid_identity_payload(&extra_user_field));

        let mut extra_membership_field = valid;
        extra_membership_field["memberships"][0]["status"] = serde_json::json!("active");
        assert!(!valid_identity_payload(&extra_membership_field));
    }

    #[test]
    fn identity_payload_requires_complete_typed_user_and_membership_records() {
        let valid = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": "Portal User"
            },
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example Tenant",
                "role": "assessor"
            }]
        });
        assert!(valid_identity_payload(&valid));

        let missing_user_id = serde_json::json!({
            "user": {"email": "user@example.org", "displayName": "Portal User"},
            "memberships": []
        });
        assert!(!valid_identity_payload(&missing_user_id));

        let whitespace_user_id = serde_json::json!({
            "user": {"id": "   ", "email": null, "displayName": null},
            "memberships": []
        });
        assert!(!valid_identity_payload(&whitespace_user_id));

        let malformed_membership = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": null
            },
            "memberships": [{"tenantId": "not-a-uuid", "tenantName": "Tenant", "role": "assessor"}]
        });
        assert!(!valid_identity_payload(&malformed_membership));
    }

    #[test]
    fn identity_payload_rejects_wrong_optional_user_field_types_and_blank_tenant_names() {
        let user = serde_json::json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "email": null,
            "displayName": null
        });
        let numeric_email = serde_json::json!({
            "user": { "id": user["id"], "email": 42, "displayName": null },
            "memberships": []
        });
        assert!(!valid_identity_payload(&numeric_email));

        let non_string_display_name = serde_json::json!({
            "user": { "id": user["id"], "email": null, "displayName": false },
            "memberships": []
        });
        assert!(!valid_identity_payload(&non_string_display_name));

        let blank_tenant_name = serde_json::json!({
            "user": user,
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "  ",
                "role": "assessor"
            }]
        });
        assert!(!valid_identity_payload(&blank_tenant_name));
    }

    #[test]
    fn identity_payload_rejects_unknown_roles_and_duplicate_tenants() {
        let base_user = serde_json::json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "email": null,
            "displayName": null
        });
        let unknown_role = serde_json::json!({
            "user": base_user,
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Tenant",
                "role": "platform_superuser"
            }]
        });
        assert!(!valid_identity_payload(&unknown_role));

        let duplicate_tenant = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": null
            },
            "memberships": [
                {"tenantId": "22222222-2222-4222-8222-222222222222", "tenantName": "Tenant A", "role": "assessor"},
                {"tenantId": "22222222-2222-4222-8222-222222222222", "tenantName": "Tenant A", "role": "reviewer"}
            ]
        });
        assert!(!valid_identity_payload(&duplicate_tenant));
    }

    #[test]
    fn request_header_allowlist_drops_host_forwarding_and_unknown_headers() {
        let mut source = HeaderMap::new();
        source.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("attacker.example"),
        );
        source.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("203.0.113.10"),
        );
        source.insert(
            HeaderName::from_static("x-untrusted-custom"),
            HeaderValue::from_static("untrusted"),
        );
        source.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let mut target = reqwest::header::HeaderMap::new();
        copy_request_headers(&source, &mut target);

        assert!(!target.contains_key(axum::http::header::HOST));
        assert!(!target.contains_key("x-forwarded-for"));
        assert!(!target.contains_key("x-untrusted-custom"));
        assert_eq!(target.get(ACCEPT).unwrap(), "application/json");
    }

    #[test]
    fn duplicate_security_headers_are_preserved_for_api_rejection() {
        let mut source = HeaderMap::new();
        source.append(COOKIE, HeaderValue::from_static("__Host-gl_session=first"));
        source.append(COOKIE, HeaderValue::from_static("__Host-gl_session=second"));
        let mut target = reqwest::header::HeaderMap::new();
        copy_request_headers(&source, &mut target);
        assert_eq!(target.get_all(COOKIE).iter().count(), 2);
    }

    #[tokio::test]
    async fn authentication_method_mismatch_is_rejected_before_upstream_io() {
        let state = BffState::new(Url::parse("http://127.0.0.1:1/").unwrap()).unwrap();

        let start = Request::builder()
            .method(Method::POST)
            .uri("/auth/entra/start")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            proxy(start, state.clone()).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );

        let logout = Request::builder()
            .method(Method::GET)
            .uri("/auth/entra/logout")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            proxy(logout, state).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn oversized_request_is_rejected_before_upstream_io() {
        let state = BffState::new(Url::parse("http://127.0.0.1:1/").unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/me")
            .body(Body::from(vec![b'x'; REQUEST_LIMIT + 1]))
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    async fn mock_internal_error() -> Response {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal host and database details",
        )
            .into_response()
    }

    #[tokio::test]
    async fn upstream_server_error_body_is_not_exposed() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/error", get(mock_internal_error));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/error")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "Upstream service failed."
        );
        server.abort();
    }

    async fn mock_callback(uri: axum::extract::OriginalUri) -> StatusCode {
        if uri.0.query() == Some("code=auth-code&state=state-token") {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::BAD_REQUEST
        }
    }

    async fn mock_callback_session(uri: axum::extract::OriginalUri) -> Response {
        if uri.0.query() != Some("code=auth-code&state=state-token") {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let mut response = StatusCode::FOUND.into_response();
        response.headers_mut().insert(
            LOCATION,
            HeaderValue::from_static("https://portal.example.org/"),
        );
        response.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static(
                "__Host-gl_session=session-value; Secure; HttpOnly; Path=/; SameSite=Lax",
            ),
        );
        response.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static("__Host-gl_csrf=csrf-value; Secure; Path=/; SameSite=Lax"),
        );
        response
    }

    async fn mock_logout(headers: HeaderMap) -> StatusCode {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            == Some("__Host-gl_session=session-value; __Host-gl_csrf=csrf-value")
            && headers.get(ORIGIN).and_then(|value| value.to_str().ok())
                == Some("https://portal.example.org")
            && headers
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok())
                == Some("csrf-value")
        {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        }
    }

    async fn mock_unauthorized() -> Response {
        (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
            "authentication required",
        )
            .into_response()
    }

    #[tokio::test]
    async fn callback_relays_session_and_csrf_cookies_separately() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/auth/entra/callback", get(mock_callback_session));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/auth/entra/callback?code=auth-code&state=state-token")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers().get(LOCATION).unwrap(),
            "https://portal.example.org/"
        );
        let cookies = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(cookies.len(), 2);
        assert!(
            cookies[0]
                .to_str()
                .unwrap()
                .contains("__Host-gl_session=session-value")
        );
        assert!(cookies[0].to_str().unwrap().contains("HttpOnly"));
        assert!(
            cookies[1]
                .to_str()
                .unwrap()
                .contains("__Host-gl_csrf=csrf-value")
        );
        assert!(!cookies[1].to_str().unwrap().contains("HttpOnly"));
        server.abort();
    }

    #[tokio::test]
    async fn logout_forwards_session_origin_and_csrf_and_relays_cookie_expiration() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/auth/entra/logout", axum::routing::post(mock_logout));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/auth/entra/logout")
            .header(
                COOKIE,
                "__Host-gl_session=session-value; __Host-gl_csrf=csrf-value",
            )
            .header(ORIGIN, "https://portal.example.org")
            .header("x-csrf-token", "csrf-value")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        server.abort();
    }

    #[tokio::test]
    async fn upstream_client_errors_preserve_status_and_safe_headers() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/private", get(mock_unauthorized));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/private")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"authentication required");
        server.abort();
    }

    async fn mock_rate_limited() -> Response {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("30"))],
            "rate limit exceeded",
        )
            .into_response()
    }

    #[tokio::test]
    async fn upstream_rate_limit_preserves_retry_after_and_response_body() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/limited", get(mock_rate_limited));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/limited")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "30");
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"rate limit exceeded");
        server.abort();
    }

    async fn mock_server_error_with_cookie() -> Response {
        let mut response =
            (StatusCode::BAD_GATEWAY, "private upstream diagnostics").into_response();
        response.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static("__Host-gl_session=; Secure; HttpOnly; Path=/; Max-Age=0"),
        );
        response
    }

    #[tokio::test]
    async fn upstream_server_error_redacts_body_but_preserves_cookie_clearing() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/failure", get(mock_server_error_with_cookie));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/failure")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(response.headers().get_all(SET_COOKIE).iter().count(), 1);
        assert!(
            response
                .headers()
                .get(SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"Upstream service failed.");
        server.abort();
    }

    #[tokio::test]
    async fn proxy_preserves_entra_callback_code_and_state_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/auth/entra/callback", get(mock_callback));
            axum::serve(listener, app).await.unwrap();
        });

        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/auth/entra/callback?code=auth-code&state=state-token")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        server.abort();
    }

    async fn mock_start() -> Response {
        let mut response = StatusCode::FOUND.into_response();
        response.headers_mut().insert(
            LOCATION,
            HeaderValue::from_static(
                "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
            ),
        );
        response.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static(
                "__Host-gl_oidc_state=s; Secure; HttpOnly; Path=/; SameSite=Lax",
            ),
        );
        response.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static(
                "__Host-gl_oidc_nonce=n; Secure; HttpOnly; Path=/; SameSite=Lax",
            ),
        );
        response
    }
    async fn mock_authenticated_api(headers: HeaderMap) -> StatusCode {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            == Some("__Host-gl_session=session")
            && headers.get(ORIGIN).and_then(|value| value.to_str().ok())
                == Some("https://portal.example.org")
            && headers
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok())
                == Some("csrf-value")
        {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        }
    }

    #[tokio::test]
    async fn proxy_forwards_session_origin_and_csrf_headers_unchanged() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/me", get(mock_authenticated_api));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/me")
            .header(COOKIE, "__Host-gl_session=session")
            .header(ORIGIN, "https://portal.example.org")
            .header("x-csrf-token", "csrf-value")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        server.abort();
    }

    #[tokio::test]
    async fn proxy_relays_oidc_redirect_and_cookies_without_following_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/auth/entra/start", get(mock_start));
            axum::serve(listener, app).await.unwrap();
        });

        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/auth/entra/start")
            .body(Body::empty())
            .unwrap();
        let response = proxy(request, state).await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers().get(LOCATION).unwrap(),
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize"
        );
        assert_eq!(response.headers().get_all(SET_COOKIE).iter().count(), 2);
        server.abort();
    }

    async fn mock_not_modified() -> Response {
        (
            StatusCode::NOT_MODIFIED,
            [(CACHE_CONTROL, HeaderValue::from_static("no-cache"))],
        )
            .into_response()
    }

    #[tokio::test]
    async fn not_modified_response_is_relayed_without_a_body() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/cache", get(mock_not_modified));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/cache")
            .body(Body::empty())
            .unwrap();

        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-cache");
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
        server.abort();
    }

    async fn mock_no_content() -> Response {
        (
            StatusCode::NO_CONTENT,
            [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        )
            .into_response()
    }

    #[tokio::test]
    async fn no_content_response_is_relayed_without_a_body() {
        use axum::body::to_bytes;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/empty", get(mock_no_content));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/empty")
            .body(Body::empty())
            .unwrap();

        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
        server.abort();
    }

    async fn mock_oversized_response() -> Response {
        (
            StatusCode::OK,
            [(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            )],
            Body::from(vec![b'x'; RESPONSE_LIMIT + 1]),
        )
            .into_response()
    }

    #[tokio::test]
    async fn oversized_upstream_response_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/oversized", get(mock_oversized_response));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder()
            .uri("/api/v1/oversized")
            .body(Body::empty())
            .unwrap();

        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        server.abort();
    }

    async fn mock_portal_session_check(headers: HeaderMap) -> StatusCode {
        match headers.get(COOKIE).and_then(|value| value.to_str().ok()) {
            Some("__Host-gl_session=valid") => StatusCode::OK,
            Some("__Host-gl_session=expired") => StatusCode::UNAUTHORIZED,
            Some("__Host-gl_session=revoked") => StatusCode::FORBIDDEN,
            Some("__Host-gl_session=unavailable") => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    #[tokio::test]
    async fn portal_session_validation_uses_api_status_as_the_authority() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route("/api/v1/me", get(mock_portal_session_check));
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();

        let valid = HeaderValue::from_static("__Host-gl_session=valid");
        let expired = HeaderValue::from_static("__Host-gl_session=expired");
        let revoked = HeaderValue::from_static("__Host-gl_session=revoked");
        let unavailable = HeaderValue::from_static("__Host-gl_session=unavailable");

        assert_eq!(state.portal_session_is_valid(Some(&valid)).await, Ok(true));
        assert_eq!(
            state.portal_session_is_valid(Some(&expired)).await,
            Ok(false)
        );
        assert_eq!(
            state.portal_session_is_valid(Some(&revoked)).await,
            Ok(false)
        );
        assert_eq!(
            state.portal_session_is_valid(Some(&unavailable)).await,
            Err(())
        );
        assert_eq!(state.portal_session_is_valid(None).await, Ok(false));

        server.abort();
    }

    async fn mock_membership_directory(headers: HeaderMap, uri: axum::http::Uri) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if !uri.query().is_some_and(|query| query.contains("limit=50")
            && (!query.contains("cursor=") || (query.contains("cursor=2026-12-28T12%3A30%3A45.123456Z%2C33333333-3333-4333-8333-333333333333")
                && query.contains("role=assessor") && query.contains("status=active"))))
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let body = serde_json::json!({
            "nextCursor": "2026-12-28T12:30:45.123456Z,33333333-3333-4333-8333-333333333333",
            "items": [{
                "id": "33333333-3333-4333-8333-333333333333",
                "user_id": "44444444-4444-4444-8444-444444444444",
                "email": "member@example.org",
                "display_name": "Example Member",
                "role": "assessor",
                "status": "active",
                "created_at": "2026-12-28T12:30:45.123456Z"
            }]
        })
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_member_directory_uses_authenticated_legacy_tenant_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/memberships",
                get(mock_membership_directory),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        let payload = state
            .portal_members(
                &cookie,
                "22222222-2222-4222-8222-222222222222",
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(payload["items"][0]["role"], "assessor");
        assert_eq!(payload["items"][0]["status"], "active");
        assert!(payload["nextCursor"].as_str().is_some());
        let next = "2026-12-28T12:30:45.123456Z,33333333-3333-4333-8333-333333333333";
        let next_page = state
            .portal_members(
                &cookie,
                "22222222-2222-4222-8222-222222222222",
                Some(next),
                Some("assessor"),
                Some("active"),
            )
            .await
            .unwrap();
        assert_eq!(
            next_page["items"][0]["id"],
            "33333333-3333-4333-8333-333333333333"
        );
        server.abort();
    }

    async fn mock_duplicate_membership_directory(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let member = serde_json::json!({
            "id": "33333333-3333-4333-8333-333333333333",
            "user_id": "44444444-4444-4444-8444-444444444444",
            "email": "member@example.org",
            "display_name": "Example Member",
            "role": "assessor",
            "status": "active",
            "created_at": "2026-12-28T12:30:45.123456Z"
        });
        let body = serde_json::json!({
            "nextCursor": null,
            "items": [member.clone(), member]
        })
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_member_directory_rejects_duplicate_membership_ids() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/memberships",
                get(mock_duplicate_membership_directory),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        assert!(
            state
                .portal_members(
                    &cookie,
                    "22222222-2222-4222-8222-222222222222",
                    None,
                    None,
                    None,
                )
                .await
                .is_err(),
            "duplicate membership identifiers must never reach the portal renderer"
        );
        server.abort();
    }

    async fn mock_invalid_membership_cursor(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = serde_json::json!({
            "nextCursor": "not-a-canonical-cursor",
            "items": []
        })
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_member_directory_rejects_malformed_pagination_cursor() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/memberships",
                get(mock_invalid_membership_cursor),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        assert!(
            state
                .portal_members(
                    &cookie,
                    "22222222-2222-4222-8222-222222222222",
                    None,
                    None,
                    None,
                )
                .await
                .is_err(),
            "malformed pagination cursors must not be rendered as navigation links"
        );
        server.abort();
    }

    #[tokio::test]
    async fn portal_member_directory_rejects_invalid_tenant_ids_before_network_access() {
        let state = BffState::new(Url::parse("http://127.0.0.1:1/").unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        assert!(
            state
                .portal_members(&cookie, "../members", None, None, None)
                .await
                .is_err()
        );
        assert!(
            state
                .portal_members(
                    &cookie,
                    "22222222-2222-4222-8222-222222222222",
                    None,
                    Some("owner"),
                    None
                )
                .await
                .is_err()
        );
        assert!(
            state
                .portal_members(
                    &cookie,
                    "22222222-2222-4222-8222-222222222222",
                    None,
                    None,
                    Some("pending")
                )
                .await
                .is_err()
        );
    }

    async fn mock_report_list(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = serde_json::json!({
            "items": [{
                "id": "44444444-4444-4444-8444-444444444444",
                "engagement_id": "33333333-3333-4333-8333-333333333333",
                "report_version": 2,
                "status": "in_review",
                "generated_by": "11111111-1111-4111-8111-111111111111",
                "approved_by": null,
                "generated_at": "2026-12-28T12:30:45.123456Z",
                "approved_at": null,
                "created_at": "2026-12-28T12:30:45.123456Z"
            }]
        })
        .to_string();
        let content_length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&content_length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_report_list_uses_authenticated_tenant_scoped_bff_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/reports",
                get(mock_report_list),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        let payload = state
            .portal_reports(
                &cookie,
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
            )
            .await
            .unwrap();
        assert_eq!(payload["items"][0]["report_version"], 2);
        assert_eq!(payload["items"][0]["status"], "in_review");
        server.abort();
    }

    #[tokio::test]
    async fn portal_session_validation_fails_closed_when_api_is_unreachable() {
        let state = BffState::new(Url::parse("http://127.0.0.1:1/").unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=unverified");
        assert_eq!(state.portal_session_is_valid(Some(&cookie)).await, Err(()));
        assert_eq!(state.portal_session_is_valid(None).await, Ok(false));
    }

    #[test]
    fn remediation_list_schema_is_tenant_scoped_bounded_and_strict() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let finding_id = "55555555-5555-4555-8555-555555555555";
        let valid = serde_json::json!({"items":[{
            "id":"88888888-8888-4888-8888-888888888888",
            "tenant_id":tenant_id,
            "finding_id":finding_id,
            "description":"Rotate exposed credentials",
            "owner_user_id":null,
            "due_date":"2027-01-31",
            "status":"in_progress",
            "completed_at":null,
            "created_at":"2027-01-01T12:30:45.123456Z"
        }]});
        assert!(valid_remediation_list(&valid, tenant_id, finding_id));
        let mut wrong_tenant = valid.clone();
        wrong_tenant["items"][0]["tenant_id"] =
            serde_json::json!("99999999-9999-4999-8999-999999999999");
        assert!(!valid_remediation_list(
            &wrong_tenant,
            tenant_id,
            finding_id
        ));
        let mut invalid_status = valid.clone();
        invalid_status["items"][0]["status"] = serde_json::json!("finished");
        assert!(!valid_remediation_list(
            &invalid_status,
            tenant_id,
            finding_id
        ));
        let mut unexpected = valid.clone();
        unexpected["items"][0]["storage_object_key"] = serde_json::json!("private");
        assert!(!valid_remediation_list(&unexpected, tenant_id, finding_id));
    }
    #[test]
    fn assignment_list_contract_rejects_malformed_or_ambiguous_records() {
        let valid = serde_json::json!({"items":[{
            "id":"88888888-8888-4888-8888-888888888888",
            "membership_id":"77777777-7777-4777-8777-777777777777",
            "user_id":"11111111-1111-4111-8111-111111111111",
            "email":"reviewer@example.test",
            "display_name":"Reviewer",
            "assignment_role":"reviewer",
            "status":"active",
            "assigned_at":"2027-01-01T12:30:45.123456Z",
            "revoked_at":null
        }]});
        assert!(valid_assignment_list(&valid));
        assert!(valid_assignment_list(&serde_json::json!({"items":[]})));
        let mut extra = valid.clone();
        extra["items"][0]["storage_key"] = serde_json::json!("must-not-leak");
        assert!(!valid_assignment_list(&extra));
        let mut invalid_role = valid.clone();
        invalid_role["items"][0]["assignment_role"] = serde_json::json!("tenant_administrator");
        assert!(!valid_assignment_list(&invalid_role));
        let mut duplicate = valid.clone();
        duplicate["items"]
            .as_array_mut()
            .unwrap()
            .push(valid["items"][0].clone());
        assert!(!valid_assignment_list(&duplicate));
        let mut invalid_timestamp = valid.clone();
        invalid_timestamp["items"][0]["assigned_at"] = serde_json::json!("yesterday");
        assert!(!valid_assignment_list(&invalid_timestamp));
        let mut invalid_revocation = valid.clone();
        invalid_revocation["items"][0]["status"] = serde_json::json!("revoked");
        assert!(!valid_assignment_list(&invalid_revocation));
    }

    async fn mock_assignment_list(headers: HeaderMap) -> Response {
        if headers.get(COOKIE).and_then(|value| value.to_str().ok())
            != Some("__Host-gl_session=valid")
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = serde_json::json!({"items":[{
            "id":"88888888-8888-4888-8888-888888888888",
            "membership_id":"77777777-7777-4777-8777-777777777777",
            "user_id":"11111111-1111-4111-8111-111111111111",
            "email":"reviewer@example.test",
            "display_name":"Reviewer",
            "assignment_role":"reviewer",
            "status":"active",
            "assigned_at":"2027-01-01T12:30:45.123456Z",
            "revoked_at":null
        }]})
        .to_string();
        let length = body.len().to_string();
        let mut response = body.into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&length).unwrap(),
        );
        response
    }

    #[tokio::test]
    async fn portal_assignments_uses_authenticated_engagement_scoped_bff_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/assignments",
                get(mock_assignment_list),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = HeaderValue::from_static("__Host-gl_session=valid");
        let payload = state
            .portal_assignments(
                &cookie,
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
            )
            .await
            .unwrap();
        assert_eq!(payload["items"][0]["assignment_role"], "reviewer");
        assert_eq!(payload["items"][0]["status"], "active");
        server.abort();
    }
}
