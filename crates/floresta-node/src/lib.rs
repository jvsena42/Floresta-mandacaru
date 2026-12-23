// SPDX-License-Identifier: MIT OR Apache-2.0

// cargo docs customization
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/249173822")]
#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/getfloresta/floresta-media/master/logo_png/Icon-Green(main).png"
)]

mod capped_log_file;
mod config_file;
mod error;
mod florestad;
#[cfg(feature = "json-rpc")]
#[cfg_attr(not(test), deny(clippy::unwrap_used))]
mod json_rpc;
mod logging;
#[cfg(feature = "zmq-server")]
mod zmq;

pub use florestad::AssumeUtreexoValue;
pub use florestad::AssumeValidArg;
pub use florestad::Config;
pub use florestad::DumpError;
pub use florestad::Florestad;
pub use florestad::SnapshotError;
pub use florestad::UtreexoSnapshot;
#[cfg(feature = "json-rpc")]
pub use json_rpc::auth::basic;
pub use logging::init_logging;
pub use tracing_appender::non_blocking::WorkerGuard;
