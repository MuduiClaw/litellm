//! Everything that reads the operator's database url. The other modules work from the parsed `DatabaseUrl`.

mod database_url;
mod query;
mod tls;

pub use database_url::DatabaseUrl;
pub(crate) use database_url::{Authority, DEFAULT_PORT, host_name, is_postgres};
pub(crate) use query::{ChannelBinding, Key, Query, SslModeText};
pub(crate) use tls::SYSTEM_ROOTS;
