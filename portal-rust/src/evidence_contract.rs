//! Canonical evidence metadata validation shared by the portal BFF and API.
//! Keep boundary rules here so independently deployed layers cannot drift.

pub const MAX_EVIDENCE_BYTES: i64 = 25_000_000;
pub const MAX_EVIDENCE_FILENAME_CHARS: usize = 255;
pub const MAX_EVIDENCE_MEDIA_TYPE_CHARS: usize = 120;

pub fn valid_filename(value: &str) -> bool {
    let filename = value.trim();
    !filename.is_empty()
        && !matches!(filename, "." | "..")
        && filename.chars().count() <= MAX_EVIDENCE_FILENAME_CHARS
        && !filename.contains('/')
        && !filename.contains('\\')
        // Keep original names safe across common filesystems and HTTP headers.
        && !filename.chars().any(|character| {
            character.is_control() || matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        })
        && !filename.ends_with('.')
        && !filename.ends_with(' ')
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementStatus {
    Draft,
    Active,
    InReview,
    Completed,
    Cancelled,
}

impl EngagementStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "draft" => Some(Self::Draft),
            "active" => Some(Self::Active),
            "in_review" => Some(Self::InReview),
            "completed" => Some(Self::Completed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::InReview => "in_review",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Active)
                | (Self::Draft, Self::Cancelled)
                | (Self::Active, Self::InReview)
                | (Self::Active, Self::Cancelled)
                | (Self::InReview, Self::Active)
                | (Self::InReview, Self::Completed)
                | (Self::InReview, Self::Cancelled)
        )
    }
}

pub fn valid_engagement_status(value: &str) -> bool {
    EngagementStatus::parse(value).is_some()
}

pub fn allowed_engagement_transition(from: &str, to: &str) -> bool {
    match (EngagementStatus::parse(from), EngagementStatus::parse(to)) {
        (Some(from), Some(to)) => from.can_transition_to(to),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingStatus {
    Open,
    Accepted,
    InRemediation,
    Resolved,
    Closed,
}

impl FindingStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "accepted" => Some(Self::Accepted),
            "in_remediation" => Some(Self::InRemediation),
            "resolved" => Some(Self::Resolved),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Accepted => "accepted",
            Self::InRemediation => "in_remediation",
            Self::Resolved => "resolved",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSeverity {
    Informational,
    Low,
    Moderate,
    High,
    Critical,
}

impl FindingSeverity {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "informational" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "moderate" => Some(Self::Moderate),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlAssessmentStatus {
    NotAssessed,
    InProgress,
    NeedsImprovement,
    MeetsExpectation,
    OutOfScope,
}

impl ControlAssessmentStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not_assessed" => Some(Self::NotAssessed),
            "in_progress" => Some(Self::InProgress),
            "needs_improvement" => Some(Self::NeedsImprovement),
            "meets_expectation" => Some(Self::MeetsExpectation),
            "out_of_scope" => Some(Self::OutOfScope),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAssessed => "not_assessed",
            Self::InProgress => "in_progress",
            Self::NeedsImprovement => "needs_improvement",
            Self::MeetsExpectation => "meets_expectation",
            Self::OutOfScope => "out_of_scope",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStatus {
    Pending,
    Accepted,
    Rejected,
}

impl ReviewStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportStatus {
    Draft,
    InReview,
    Approved,
    Rejected,
    Published,
    Withdrawn,
}

impl ReportStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "draft" => Some(Self::Draft),
            "in_review" => Some(Self::InReview),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "published" => Some(Self::Published),
            "withdrawn" => Some(Self::Withdrawn),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::InReview => "in_review",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Published => "published",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::InReview)
                | (Self::InReview, Self::Approved)
                | (Self::InReview, Self::Rejected)
                | (Self::Approved, Self::Published)
        )
    }
}

pub fn valid_byte_size(value: i64) -> bool {
    (1..=MAX_EVIDENCE_BYTES).contains(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_contract_rejects_paths_controls_and_oversized_unicode() {
        // Boundary validation intentionally evaluates the trimmed filename.
        // Callers must persist/use the normalized value, not the untrimmed input.
        assert!(valid_filename("  network-config.txt  "));
        assert!(valid_filename("trailing-space "));
        assert!(valid_filename(&"ع".repeat(MAX_EVIDENCE_FILENAME_CHARS)));
        assert!(!valid_filename(
            &"ع".repeat(MAX_EVIDENCE_FILENAME_CHARS + 1)
        ));
        for invalid in [
            "",
            "  ",
            ".",
            "..",
            "../private.txt",
            r"..\\private.txt",
            "alternate:stream.txt",
            "name?.txt",
            "name*.txt",
            "name|pipe.txt",
            "trailing-dot.",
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
    fn engagement_status_round_trips_canonical_wire_values() {
        for value in ["draft", "active", "in_review", "completed", "cancelled"] {
            let status = EngagementStatus::parse(value).expect("known lifecycle status");
            assert_eq!(status.as_str(), value);
        }
        for value in ["", "ACTIVE", "pending", "unknown"] {
            assert!(EngagementStatus::parse(value).is_none(), "{value}");
        }
    }

    #[test]
    fn typed_engagement_status_enforces_lifecycle_edges() {
        let draft = EngagementStatus::Draft;
        let active = EngagementStatus::Active;
        let review = EngagementStatus::InReview;
        let completed = EngagementStatus::Completed;
        let cancelled = EngagementStatus::Cancelled;

        assert!(draft.can_transition_to(active));
        assert!(draft.can_transition_to(cancelled));
        assert!(active.can_transition_to(review));
        assert!(active.can_transition_to(cancelled));
        assert!(review.can_transition_to(active));
        assert!(review.can_transition_to(completed));
        assert!(review.can_transition_to(cancelled));

        assert!(!draft.can_transition_to(completed));
        assert!(!active.can_transition_to(draft));
        assert!(!completed.can_transition_to(active));
        assert!(!cancelled.can_transition_to(active));
        assert!(!completed.can_transition_to(cancelled));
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
    fn finding_status_and_severity_round_trip_only_canonical_values() {
        for value in ["open", "accepted", "in_remediation", "resolved", "closed"] {
            let parsed = FindingStatus::parse(value).expect("known finding status");
            assert_eq!(parsed.as_str(), value);
        }
        for value in ["informational", "low", "moderate", "high", "critical"] {
            let parsed = FindingSeverity::parse(value).expect("known finding severity");
            assert_eq!(parsed.as_str(), value);
        }
        for value in ["", "OPEN", "pending", "reopened"] {
            assert!(FindingStatus::parse(value).is_none(), "{value}");
        }
        for value in ["", "Critical", "urgent", "blocker"] {
            assert!(FindingSeverity::parse(value).is_none(), "{value}");
        }
    }

    #[test]
    fn control_assessment_and_review_statuses_round_trip() {
        for value in [
            "not_assessed",
            "in_progress",
            "needs_improvement",
            "meets_expectation",
            "out_of_scope",
        ] {
            assert_eq!(
                ControlAssessmentStatus::parse(value).map(ControlAssessmentStatus::as_str),
                Some(value)
            );
        }
        for value in ["pending", "accepted", "rejected"] {
            assert_eq!(
                ReviewStatus::parse(value).map(ReviewStatus::as_str),
                Some(value)
            );
        }
        for value in ["", "approved", "done", "IN_PROGRESS"] {
            assert!(ControlAssessmentStatus::parse(value).is_none(), "{value}");
        }
        for value in ["", "approved", "in_review", "PENDING"] {
            assert!(ReviewStatus::parse(value).is_none(), "{value}");
        }
    }

    #[test]
    fn report_status_round_trip_and_transition_graph_are_closed() {
        let statuses = [
            "draft",
            "in_review",
            "approved",
            "rejected",
            "published",
            "withdrawn",
        ];
        for value in statuses {
            assert_eq!(
                ReportStatus::parse(value).map(ReportStatus::as_str),
                Some(value)
            );
        }
        assert!(ReportStatus::parse("archived").is_none());
        assert!(ReportStatus::Draft.can_transition_to(ReportStatus::InReview));
        assert!(ReportStatus::InReview.can_transition_to(ReportStatus::Approved));
        assert!(ReportStatus::InReview.can_transition_to(ReportStatus::Rejected));
        assert!(ReportStatus::Approved.can_transition_to(ReportStatus::Published));
        assert!(!ReportStatus::Draft.can_transition_to(ReportStatus::Approved));
        assert!(!ReportStatus::Rejected.can_transition_to(ReportStatus::Published));
        assert!(!ReportStatus::Published.can_transition_to(ReportStatus::Draft));
        assert!(!ReportStatus::Withdrawn.can_transition_to(ReportStatus::Published));
    }

    #[test]
    fn report_lifecycle_transition_matrix_is_exhaustive_and_fail_closed() {
        let cases = [
            (ReportStatus::Draft, ReportStatus::Draft, false),
            (ReportStatus::Draft, ReportStatus::InReview, true),
            (ReportStatus::Draft, ReportStatus::Approved, false),
            (ReportStatus::Draft, ReportStatus::Rejected, false),
            (ReportStatus::Draft, ReportStatus::Published, false),
            (ReportStatus::Draft, ReportStatus::Withdrawn, false),
            (ReportStatus::InReview, ReportStatus::Draft, false),
            (ReportStatus::InReview, ReportStatus::InReview, false),
            (ReportStatus::InReview, ReportStatus::Approved, true),
            (ReportStatus::InReview, ReportStatus::Rejected, true),
            (ReportStatus::InReview, ReportStatus::Published, false),
            (ReportStatus::InReview, ReportStatus::Withdrawn, false),
            (ReportStatus::Approved, ReportStatus::Draft, false),
            (ReportStatus::Approved, ReportStatus::InReview, false),
            (ReportStatus::Approved, ReportStatus::Approved, false),
            (ReportStatus::Approved, ReportStatus::Rejected, false),
            (ReportStatus::Approved, ReportStatus::Published, true),
            (ReportStatus::Approved, ReportStatus::Withdrawn, false),
            (ReportStatus::Rejected, ReportStatus::Draft, false),
            (ReportStatus::Rejected, ReportStatus::InReview, false),
            (ReportStatus::Rejected, ReportStatus::Approved, false),
            (ReportStatus::Rejected, ReportStatus::Rejected, false),
            (ReportStatus::Rejected, ReportStatus::Published, false),
            (ReportStatus::Rejected, ReportStatus::Withdrawn, false),
            (ReportStatus::Published, ReportStatus::Draft, false),
            (ReportStatus::Published, ReportStatus::InReview, false),
            (ReportStatus::Published, ReportStatus::Approved, false),
            (ReportStatus::Published, ReportStatus::Rejected, false),
            (ReportStatus::Published, ReportStatus::Published, false),
            (ReportStatus::Published, ReportStatus::Withdrawn, false),
            (ReportStatus::Withdrawn, ReportStatus::Draft, false),
            (ReportStatus::Withdrawn, ReportStatus::InReview, false),
            (ReportStatus::Withdrawn, ReportStatus::Approved, false),
            (ReportStatus::Withdrawn, ReportStatus::Rejected, false),
            (ReportStatus::Withdrawn, ReportStatus::Published, false),
            (ReportStatus::Withdrawn, ReportStatus::Withdrawn, false),
        ];

        for (current, next, allowed) in cases {
            assert_eq!(
                current.can_transition_to(next),
                allowed,
                "unexpected report transition: {} -> {}",
                current.as_str(),
                next.as_str()
            );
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
