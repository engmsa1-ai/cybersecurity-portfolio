//! Canonical evidence metadata validation shared by the portal BFF and API.
//! Keep boundary rules here so independently deployed layers cannot drift.

pub const MAX_EVIDENCE_BYTES: i64 = 25_000_000;
pub const MAX_EVIDENCE_FILENAME_CHARS: usize = 255;
pub const MAX_EVIDENCE_MEDIA_TYPE_CHARS: usize = 120;

pub fn valid_filename(value: &str) -> bool {
    let filename = value.trim();
    !filename.is_empty()
        && filename.chars().count() <= MAX_EVIDENCE_FILENAME_CHARS
        && !filename.contains('/')
        && !filename.contains('\\')
        && !filename.chars().any(char::is_control)
}

pub fn valid_media_type(value: &str) -> bool {
    let media_type = value.trim();
    media_type.chars().count() <= MAX_EVIDENCE_MEDIA_TYPE_CHARS
        && matches!(
            media_type.to_ascii_lowercase().as_str(),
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

pub fn valid_sensitivity(value: &str) -> bool {
    matches!(value, "internal" | "confidential" | "restricted")
}

pub fn valid_engagement_status(value: &str) -> bool {
    matches!(
        value,
        "draft" | "active" | "in_review" | "completed" | "cancelled"
    )
}

pub fn allowed_engagement_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("draft", "active")
            | ("draft", "cancelled")
            | ("active", "in_review")
            | ("active", "cancelled")
            | ("in_review", "active")
            | ("in_review", "completed")
            | ("in_review", "cancelled")
    )
}

pub fn valid_byte_size(value: i64) -> bool {
    (1..=MAX_EVIDENCE_BYTES).contains(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_contract_rejects_paths_controls_and_oversized_unicode() {
        assert!(valid_filename("  network-config.txt  "));
        assert!(valid_filename(&"ع".repeat(MAX_EVIDENCE_FILENAME_CHARS)));
        assert!(!valid_filename(
            &"ع".repeat(MAX_EVIDENCE_FILENAME_CHARS + 1)
        ));
        for invalid in [
            "",
            "  ",
            "../private.txt",
            r"..\\private.txt",
            "line\nfeed",
            "tab\tname",
        ] {
            assert!(!valid_filename(invalid), "invalid filename: {invalid:?}");
        }
    }

    #[test]
    fn media_type_contract_is_case_insensitive_but_exact_and_bounded() {
        for accepted in [
            "application/pdf",
            "TEXT/PLAIN",
            "text/csv",
            "application/json",
            "image/png",
            "image/jpeg",
            "image/webp",
            "application/zip",
        ] {
            assert!(
                valid_media_type(accepted),
                "accepted media type: {accepted}"
            );
        }
        for rejected in [
            "",
            "text/plain; charset=utf-8",
            "application/x-executable",
            "text/html",
        ] {
            assert!(
                !valid_media_type(rejected),
                "rejected media type: {rejected}"
            );
        }
    }

    #[test]
    fn sensitivity_contract_fails_closed() {
        for accepted in ["internal", "confidential", "restricted"] {
            assert!(valid_sensitivity(accepted));
        }
        for rejected in ["", "public", "secret", "Restricted"] {
            assert!(!valid_sensitivity(rejected));
        }
    }

    #[test]
    fn engagement_lifecycle_contract_allows_only_seven_transitions() {
        let allowed = [
            ("draft", "active"),
            ("draft", "cancelled"),
            ("active", "in_review"),
            ("active", "cancelled"),
            ("in_review", "active"),
            ("in_review", "completed"),
            ("in_review", "cancelled"),
        ];
        for (from, to) in allowed {
            assert!(valid_engagement_status(from));
            assert!(valid_engagement_status(to));
            assert!(allowed_engagement_transition(from, to), "{from} -> {to}");
        }

        for (from, to) in [
            ("draft", "completed"),
            ("draft", "in_review"),
            ("active", "draft"),
            ("active", "completed"),
            ("in_review", "draft"),
            ("completed", "active"),
            ("cancelled", "active"),
            ("unknown", "active"),
            ("active", "unknown"),
            ("draft", "draft"),
        ] {
            assert!(!allowed_engagement_transition(from, to), "{from} -> {to}");
        }
        for invalid in ["", "unknown", "ACTIVE"] {
            assert!(!valid_engagement_status(invalid), "{invalid}");
        }
    }

    #[test]
    fn byte_size_contract_enforces_inclusive_bounds() {
        assert!(valid_byte_size(1));
        assert!(valid_byte_size(MAX_EVIDENCE_BYTES));
        for rejected in [i64::MIN, -1, 0, MAX_EVIDENCE_BYTES + 1, i64::MAX] {
            assert!(!valid_byte_size(rejected));
        }
    }
}
