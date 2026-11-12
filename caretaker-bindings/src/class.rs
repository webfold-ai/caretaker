//! Which of the fleet's four situations a repository is in.

use serde::{Deserialize, Serialize};

use crate::scan::{DeriveKind, Exposure, Package};

/// How a repository's schema-bearing types can reach other languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingsClass {
    /// Some type derives `Facet`: every target, through `wirefold_facet`.
    Facet,
    /// Some type derives `schemars::JsonSchema`: a JSON Schema document per root.
    Schemars,
    /// Types derive serde and nothing that describes a schema: the standard cannot generate
    /// anything until one of the other derives is added.
    SerdeOnly,
    /// No type derives serde, Facet or JsonSchema. Nothing to bind.
    NoTypes,
}

impl BindingsClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Facet => "facet",
            Self::Schemars => "schemars",
            Self::SerdeOnly => "serde-only",
            Self::NoTypes => "no-types",
        }
    }
}

/// What kind of generator a package gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeneratorKind {
    Facet,
    Schemars,
}

impl GeneratorKind {
    pub fn derive(self) -> DeriveKind {
        match self {
            Self::Facet => DeriveKind::Facet,
            Self::Schemars => DeriveKind::JsonSchema,
        }
    }
}

/// The generator a package needs, if any. Facet wins when a package has both derives, because it
/// reaches more targets.
pub fn package_kind(p: &Package) -> Option<GeneratorKind> {
    let has = |k| p.types.iter().any(|t| t.kinds.contains(&k));
    if has(DeriveKind::Facet) {
        Some(GeneratorKind::Facet)
    } else if has(DeriveKind::JsonSchema) {
        Some(GeneratorKind::Schemars)
    } else {
        None
    }
}

pub fn classify(e: &Exposure) -> BindingsClass {
    let mut schemars = false;
    let mut serde = false;
    for (_, t) in e.types() {
        if t.kinds.contains(&DeriveKind::Facet) {
            return BindingsClass::Facet;
        }
        schemars |= t.kinds.contains(&DeriveKind::JsonSchema);
        serde |= t.kinds.contains(&DeriveKind::Serde);
    }
    if schemars {
        BindingsClass::Schemars
    } else if serde {
        BindingsClass::SerdeOnly
    } else {
        BindingsClass::NoTypes
    }
}
