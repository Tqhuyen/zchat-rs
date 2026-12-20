use thiserror::Error;

/// Errors surfaced by the `zchat` client.
#[derive(Debug, Error)]
pub enum Error {
    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("the server rejected or returned an application error (code {code}): {message}")]
    Api { code: i64, message: String },

    #[error("invalid websocket frame: {0}")]
    Frame(String),

    #[error("missing cipher key: the server has not delivered the per-connection key yet")]
    MissingCipherKey,

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("websocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    #[error("url error: {0}")]
    Url(#[from] url::ParseError),

    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
