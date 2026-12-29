/// Deserialize an optional request field only when it is present and non-null.
/// Missing fields still use `None` via `#[serde(default)]`; explicit JSON null is rejected
/// to match the TypeScript Zod `.optional()` contract.
pub fn deserialize_non_null_optional<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <T as serde::Deserialize<'de>>::deserialize(deserializer).map(Some)
}
