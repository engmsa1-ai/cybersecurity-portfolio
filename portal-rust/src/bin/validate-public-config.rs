const CONFIG: &str = include_str!("../../../portal/public/config.js");

const REQUIRED: &[&str] = &[
    "apiBaseUrl",
    "authority",
    "clientId",
    "apiAudience",
    "redirectUri",
    "postLogoutRedirectUri",
    "scope",
];

fn validate(source: &str) -> Result<(), String> {
    let missing: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|key| {
            let pattern = format!("{key}:");
            !source.contains(&pattern)
        })
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "Portal configuration is missing required keys: {}",
            missing.join(", ")
        ));
    }
    if ["clientSecret", "client_secret", "privateKey", "private_key"]
        .iter()
        .any(|field| source.contains(field))
    {
        return Err(
            "A private credential field must never be shipped in browser configuration.".to_owned(),
        );
    }
    Ok(())
}

fn main() {
    if let Err(error) = validate(CONFIG) {
        eprintln!("{error}");
        std::process::exit(1);
    }
    println!("Portal public configuration schema: valid.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_public_config_has_required_keys_and_no_private_credentials() {
        validate(CONFIG).unwrap();
    }

    #[test]
    fn rejects_missing_required_fields() {
        assert!(validate("window.GLOBAL_LINE_CONFIG = {};").is_err());
    }

    #[test]
    fn rejects_private_credential_fields() {
        let config = "apiBaseUrl: '', authority: '', clientId: '', apiAudience: '', redirectUri: '', postLogoutRedirectUri: '', scope: '', clientSecret: 'never'";
        assert!(validate(config).unwrap_err().contains("private credential"));
    }
}
