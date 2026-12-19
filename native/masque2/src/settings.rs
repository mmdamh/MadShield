//! Tunables come from the environment (the app sets them); one reader so tests can look at one place.

pub fn var(key: impl AsRef<str>) -> Result<String, std::env::VarError> {
    std::env::var(key.as_ref())
}
