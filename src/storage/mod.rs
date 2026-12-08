// storage: persistent identity, trust store and audit files (separate from runtime state).
pub mod cli_files;
pub mod database;
pub mod files;
pub mod secure_file;

pub use files::{FilesError, GridPaths};
pub use secure_file::StorageError;