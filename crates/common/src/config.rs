//! Environment configuration.
//!
//! Secrets are only ever accepted as a path in `<KEY>_FILE`. A secret placed
//! directly in an environment variable leaks through `docker inspect`,
//! `/proc/<pid>/environ` and crash reports, so that form is rejected outright.

use std::str::FromStr;

use secrecy::SecretString;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is not set")]
    Missing(String),
    #[error("{key} is invalid: {reason}")]
    Invalid { key: String, reason: String },
    #[error("{0} must not hold a secret directly; set {0}_FILE to a file path")]
    InlineSecret(String),
    #[error("the file named by {0} is empty")]
    EmptySecret(String),
    #[error("cannot read the file named by {key}: {source}")]
    SecretFile { key: String, source: std::io::Error },
}

type Lookup = dyn Fn(&str) -> Option<String> + Send + Sync;

/// Where settings come from. Injectable, because mutating the real process
/// environment in tests is `unsafe` in edition 2024.
pub struct Env {
    lookup: Box<Lookup>,
}

impl Env {
    #[must_use]
    pub fn process() -> Self {
        Self::from_fn(|key| std::env::var(key).ok())
    }

    pub fn from_fn(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            lookup: Box::new(lookup),
        }
    }

    /// Reads a setting, treating an empty value as unset.
    fn get(&self, key: &str) -> Option<String> {
        (self.lookup)(key).filter(|value| !value.is_empty())
    }

    /// # Errors
    /// If the variable is unset or does not parse.
    pub fn required<T>(&self, key: &str) -> Result<T, ConfigError>
    where
        T: FromStr<Err: std::fmt::Display>,
    {
        self.optional(key)?
            .ok_or_else(|| ConfigError::Missing(key.to_owned()))
    }

    /// # Errors
    /// If the variable is set but does not parse.
    pub fn optional<T>(&self, key: &str) -> Result<Option<T>, ConfigError>
    where
        T: FromStr<Err: std::fmt::Display>,
    {
        self.get(key)
            .map(|raw| {
                raw.parse().map_err(|error: T::Err| ConfigError::Invalid {
                    key: key.to_owned(),
                    reason: error.to_string(),
                })
            })
            .transpose()
    }

    /// Like [`secret`](Self::secret), but `None` if the file is not set or empty.
    ///
    /// # Errors
    /// If the secret was passed inline, or its file cannot be read.
    pub fn optional_secret(&self, key: &str) -> Result<Option<SecretString>, ConfigError> {
        let file_key = format!("{key}_FILE");
        match self.secret(key) {
            Ok(secret) => Ok(Some(secret)),
            Err(ConfigError::Missing(missing)) if missing == file_key => Ok(None),
            Err(ConfigError::EmptySecret(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Reads the secret stored in the file named by `<key>_FILE`.
    ///
    /// # Errors
    /// If the secret was passed inline, or its file is unset, unreadable or empty.
    pub fn secret(&self, key: &str) -> Result<SecretString, ConfigError> {
        if self.get(key).is_some() {
            return Err(ConfigError::InlineSecret(key.to_owned()));
        }
        let file_key = format!("{key}_FILE");
        let path: String = self.required(&file_key)?;
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::SecretFile {
            key: file_key.clone(),
            source,
        })?;
        let value = raw.trim_end_matches(['\r', '\n']);
        if value.is_empty() {
            return Err(ConfigError::EmptySecret(file_key));
        }
        Ok(SecretString::from(value))
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        Env::from_fn(move |key| {
            pairs
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        })
    }

    #[test]
    fn empty_counts_as_missing() {
        let result = env(&[("PORT", "")]).required::<u16>("PORT");
        assert!(matches!(result, Err(ConfigError::Missing(_))));
    }

    #[test]
    fn unparsable_value_is_an_error_even_when_optional() {
        let result = env(&[("PORT", "eighty")]).optional::<u16>("PORT");
        assert!(matches!(result, Err(ConfigError::Invalid { .. })));
    }

    #[test]
    fn inline_secret_is_rejected_without_echoing_it() {
        let error = env(&[("PW", "hunter2"), ("PW_FILE", "/x")])
            .secret("PW")
            .unwrap_err();
        assert!(matches!(error, ConfigError::InlineSecret(_)));
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn an_optional_secret_may_be_absent_but_not_unreadable() {
        let read = |pairs: &[(&str, &str)]| env(pairs).optional_secret("PW");
        assert!(matches!(read(&[]), Ok(None)));
        assert!(matches!(read(&[("PW_FILE", "/dev/null")]), Ok(None)));
        let missing = read(&[("PW_FILE", "/does/not/exist")]);
        assert!(matches!(missing, Err(ConfigError::SecretFile { .. })));
        let inline = read(&[("PW", "x")]);
        assert!(matches!(inline, Err(ConfigError::InlineSecret(_))));
    }

    #[test]
    fn secret_file_is_read_trimmed_and_redacted_in_debug() {
        let path = std::env::temp_dir().join(format!("feed-secret-{}", std::process::id()));
        std::fs::write(&path, "s3cret \n").unwrap();
        let secret = env(&[("PW_FILE", path.to_str().unwrap())]).secret("PW");
        std::fs::remove_file(&path).unwrap();
        let secret = secret.unwrap();
        // Only the line ending is trimmed: trailing spaces may be significant.
        assert_eq!(secret.expose_secret(), "s3cret ");
        assert!(!format!("{secret:?}").contains("s3cret"));
    }
}
