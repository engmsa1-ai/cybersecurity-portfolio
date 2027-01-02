use std::{env, path::Path};

use url::Url;

const REQUIRED: &[&str] = &[
    "DATABASE_URL",
    "OIDC_ISSUER",
    "OIDC_AUDIENCE",
    "OIDC_JWKS_URL",
    "CORS_ORIGIN",
];

fn is_placeholder(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "example.invalid",
        "example.com",
        "replace_with",
        "changeme",
        "localhost",
        "127.0.0.1",
        "your-domain",
        "your-client-id",
        "your_host",
    ]
    .iter()
    .any(|marker| value.contains(marker))
}

fn validate(values: &[(String, String)]) -> Vec<String> {
    let get = |key: &str| {
        values
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let mut errors = Vec::new();

    for key in REQUIRED {
        match get(key) {
            None => errors.push(format!("{key} is required")),
            Some(value) if value.trim().is_empty() => errors.push(format!("{key} is required")),
            Some(value) if is_placeholder(value) => {
                errors.push(format!("{key} contains a placeholder or local-only value"))
            }
            Some(_) => {}
        }
    }

    if get("NODE_ENV") != Some("production") {
        errors.push("NODE_ENV must be production".to_owned());
    }
    if get("HOST") != Some("0.0.0.0") {
        errors.push("HOST must be 0.0.0.0 in the container runtime".to_owned());
    }
    match get("PORT").and_then(|value| value.parse::<u16>().ok()) {
        Some(port) if port > 0 => {}
        _ => errors.push("PORT must be an integer from 1 to 65535".to_owned()),
    }

    if let Some(database_url) = get("DATABASE_URL") {
        match Url::parse(database_url) {
            Ok(database) => {
                if !matches!(database.scheme(), "postgres" | "postgresql") {
                    errors.push("DATABASE_URL must use PostgreSQL".to_owned());
                }
                if database.host_str().is_none() {
                    errors.push("DATABASE_URL must include a database host".to_owned());
                }
                if database
                    .query_pairs()
                    .find(|(key, _)| key == "sslmode")
                    .map(|(_, value)| value.into_owned())
                    .as_deref()
                    != Some("verify-full")
                {
                    errors.push("DATABASE_URL must set sslmode=verify-full".to_owned());
                }
                if database.path().trim_matches('/').is_empty() {
                    errors.push("DATABASE_URL must include a database name".to_owned());
                }
            }
            Err(_) => errors.push("DATABASE_URL must be a valid PostgreSQL URL".to_owned()),
        }
    }

    for key in ["OIDC_ISSUER", "OIDC_JWKS_URL", "CORS_ORIGIN"] {
        let Some(value) = get(key) else { continue };
        if value.trim().is_empty() {
            continue;
        }
        match Url::parse(value) {
            Ok(url) => {
                if url.scheme() != "https" {
                    errors.push(format!("{key} must use HTTPS"));
                }
                if key == "CORS_ORIGIN"
                    && (url.path() != "/"
                        || url.query().is_some()
                        || url.fragment().is_some()
                        || !url.username().is_empty()
                        || url.password().is_some())
                {
                    errors.push(
                        "CORS_ORIGIN must be an origin only, without path, query, or fragment"
                            .to_owned(),
                    );
                }
            }
            Err(_) => errors.push(format!("{key} must be a valid URL")),
        }
    }

    if get("OIDC_AUDIENCE").is_some_and(|value| value.len() > 256) {
        errors.push("OIDC_AUDIENCE must be 256 characters or fewer".to_owned());
    }
    if let Some(font_path) = get("PDF_FONT_PATH")
        && (!Path::new(font_path).is_file() || std::fs::File::open(font_path).is_err())
    {
        errors.push("PDF_FONT_PATH is configured but the font file is not readable".to_owned());
    }

    errors
}

fn run_self_tests() -> Result<(), String> {
    let valid = vec![
        ("NODE_ENV".into(), "production".into()),
        ("HOST".into(), "0.0.0.0".into()),
        ("PORT".into(), "3001".into()),
        ("DATABASE_URL".into(), "postgresql://app_user:synthetic-password@db.prod.example.net:5432/assessment?sslmode=verify-full".into()),
        ("OIDC_ISSUER".into(), "https://login.identity-provider.net/tenant".into()),
        ("OIDC_AUDIENCE".into(), "global-line-assessment-api".into()),
        ("OIDC_JWKS_URL".into(), "https://login.identity-provider.net/tenant/.well-known/jwks.json".into()),
        ("CORS_ORIGIN".into(), "https://portal.customer-domain.net".into()),
    ];
    if !validate(&valid).is_empty() {
        return Err("positive production preflight self-test failed".into());
    }

    let mut invalid = valid.clone();
    invalid
        .iter_mut()
        .find(|(key, _)| key == "DATABASE_URL")
        .unwrap()
        .1 = "postgresql://app@localhost/db".into();
    invalid
        .iter_mut()
        .find(|(key, _)| key == "OIDC_ISSUER")
        .unwrap()
        .1 = "http://identity.example.invalid/tenant".into();
    invalid
        .iter_mut()
        .find(|(key, _)| key == "CORS_ORIGIN")
        .unwrap()
        .1 = "https://portal.customer-domain.net/path".into();
    if validate(&invalid).len() < 3 {
        return Err("negative production preflight self-test failed".into());
    }

    for (key, value) in [
        ("OIDC_ISSUER", "https://identity.example.invalid/tenant"),
        ("OIDC_JWKS_URL", "https://identity.example.com/jwks.json"),
        ("OIDC_AUDIENCE", "your-client-id"),
        (
            "DATABASE_URL",
            "postgresql://app@127.0.0.1:5432/assessment?sslmode=verify-full",
        ),
    ] {
        let mut candidate = valid.clone();
        candidate
            .iter_mut()
            .find(|(name, _)| name == key)
            .unwrap()
            .1 = value.into();
        if !validate(&candidate)
            .iter()
            .any(|error| error.contains("placeholder or local-only"))
        {
            return Err(format!("placeholder rejection self-test failed for {key}"));
        }
    }
    Ok(())
}

fn main() {
    if env::args().any(|argument| argument == "--self-test") {
        if let Err(error) = run_self_tests() {
            eprintln!("Production preflight self-test failed: {error}");
            std::process::exit(1);
        }
        println!(
            "Production deployment preflight self-tests passed (positive and negative cases)."
        );
        return;
    }

    let values: Vec<(String, String)> = env::vars().collect();
    let errors = validate(&values);
    if !errors.is_empty() {
        eprintln!("Production deployment preflight failed:");
        for error in errors {
            eprintln!("- {error}");
        }
        std::process::exit(1);
    }
    println!(
        "Production environment shape is valid. This does not test connectivity, identity-provider behavior, migrations, or security controls."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_tests_pass() {
        run_self_tests().unwrap();
    }

    #[test]
    fn rejects_non_origin_cors_values() {
        let values = vec![
            ("NODE_ENV".into(), "production".into()),
            ("HOST".into(), "0.0.0.0".into()),
            ("PORT".into(), "3001".into()),
            (
                "DATABASE_URL".into(),
                "postgresql://app@db.internal:5432/app?sslmode=verify-full".into(),
            ),
            (
                "OIDC_ISSUER".into(),
                "https://identity.internal/tenant".into(),
            ),
            ("OIDC_AUDIENCE".into(), "assessment-api".into()),
            (
                "OIDC_JWKS_URL".into(),
                "https://identity.internal/keys".into(),
            ),
            ("CORS_ORIGIN".into(), "https://portal.internal/path".into()),
        ];
        assert!(
            validate(&values)
                .iter()
                .any(|error| error.contains("origin only"))
        );
    }
}
