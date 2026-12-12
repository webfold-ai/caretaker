use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub type AuthResult<T> = Result<T, AuthError>;

/// Why a token-validating backend refused a token. The names are stable, safe to show to the caller and to count in metrics; none of
/// them carries any part of the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No token was presented.
    Absent,
    /// Not a JWT we can read: bad encoding, a missing required claim, or an algorithm we do not accept.
    Malformed,
    /// The token names a signing key the issuer does not publish.
    UnknownKey,
    /// The signature does not verify under the issuer's key.
    BadSignature,
    /// The `iss` claim is not our issuer.
    WrongIssuer,
    /// The `aud` claim does not include the audience this registry serves.
    WrongAudience,
    /// The `exp` claim is in the past.
    Expired,
    /// The cached signing keys are older than the configured bound and the issuer could not be reached to refresh them.
    JwksStale,
    /// The `nbf` claim is in the future.
    NotYetValid,
}

impl Refusal {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "token_absent",
            Self::Malformed => "token_malformed",
            Self::UnknownKey => "unknown_signing_key",
            Self::BadSignature => "bad_signature",
            Self::WrongIssuer => "wrong_issuer",
            Self::WrongAudience => "wrong_audience",
            Self::Expired => "token_expired",
            Self::NotYetValid => "token_not_yet_valid",
            Self::JwksStale => "issuer_jwks_stale",
        }
    }
}

#[derive(Error, Debug)]
pub enum AuthError {
    #[error(
        "The credentials were missing, or were insufficient to perform the operation requested"
    )]
    Unauthorized,
    #[error("The client is not allowed to perform the operation requested")]
    Forbidden,
    #[error("The credentials supplied were invalid")]
    InvalidCredentials,
    /// A token-validating backend refused the token for a named reason (see [`Refusal`]). Always HTTP 401.
    #[error("The token was refused: {}", .0.name())]
    TokenRefused(Refusal),
    /// The token is valid but lacks a scope this operation requires (HTTP 403). The scope name is configuration, not a secret.
    #[error("The token lacks the required scope: {0}")]
    InsufficientScope(String),
    #[error("This operation is not implemented")]
    Unimplemented,
    #[error("The requested crate does not exist")]
    CrateNotFound,
    #[error("Internal error ({})", error_id(_0))]
    ServiceError(#[from] anyhow::Error),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let code = match &self {
            Self::Forbidden | Self::InsufficientScope(_) => StatusCode::FORBIDDEN,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::CrateNotFound => StatusCode::NOT_FOUND,
            Self::InvalidCredentials | Self::TokenRefused(_) => StatusCode::UNAUTHORIZED,
            Self::Unimplemented => StatusCode::NOT_IMPLEMENTED,
            Self::ServiceError(error) => {
                tracing::error!(?error, "Encountered service error in auth operation");

                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (code, self.to_string()).into_response()
    }
}

/// We can't disclose the acutal message, it could contian private info or attacker-injected strings.
/// But it is useful to differentiate between different types of internal errors.
fn error_id(err: &anyhow::Error) -> String {
    let msg = err.to_string();
    format!("{:.6x}", Sha256::digest(msg.as_bytes()))
}
