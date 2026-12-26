// SPDX-License-Identifier: Apache-2.0
use thiserror::Error;

/// The error of a function run on the connection of a store: what SQLite
/// said, or what the function refused for a reason of its own.
#[cfg(feature = "sqlite")]
#[derive(Debug)]
pub enum SqlError {
    /// The connection was closed and takes no more calls.
    ConnectionClosed,
    /// SQLite could not close the connection.
    Close(rusqlite::Error),
    Rusqlite(rusqlite::Error),
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
}

#[cfg(feature = "sqlite")]
pub type SqlResult<T> = Result<T, SqlError>;

#[cfg(feature = "sqlite")]
impl std::fmt::Display for SqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionClosed => write!(f, "ConnectionClosed"),
            Self::Close(e) => write!(f, "Close(\"{e}\")"),
            Self::Rusqlite(e) => write!(f, "Rusqlite(\"{e}\")"),
            Self::Other(e) => write!(f, "Other(\"{e}\")"),
        }
    }
}

#[cfg(feature = "sqlite")]
impl std::error::Error for SqlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConnectionClosed => None,
            Self::Close(e) | Self::Rusqlite(e) => Some(e),
            Self::Other(e) => Some(&**e),
        }
    }
}

#[cfg(feature = "sqlite")]
impl From<rusqlite::Error> for SqlError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Rusqlite(e)
    }
}

#[cfg(feature = "sqlite")]
impl From<tokio_rusqlite::Error<SqlError>> for SqlError {
    fn from(e: tokio_rusqlite::Error<SqlError>) -> Self {
        match e {
            tokio_rusqlite::Error::ConnectionClosed => Self::ConnectionClosed,
            tokio_rusqlite::Error::Close((_, e)) => Self::Close(e),
            tokio_rusqlite::Error::Error(e) => e,
            e => Self::Other(e.to_string().into()),
        }
    }
}

#[cfg(feature = "sqlite")]
impl From<tokio_rusqlite::Error> for SqlError {
    fn from(e: tokio_rusqlite::Error) -> Self {
        match e {
            tokio_rusqlite::Error::ConnectionClosed => Self::ConnectionClosed,
            tokio_rusqlite::Error::Close((_, e)) => Self::Close(e),
            tokio_rusqlite::Error::Error(e) => Self::Rusqlite(e),
            e => Self::Other(e.to_string().into()),
        }
    }
}

#[derive(Error, Debug)]
pub enum DbError {
    /// Said with the words of SQLite or of the check that refused the
    /// database (not the `Rusqlite("...")` of [`SqlError`]), and with no source:
    /// the text already has it, and a chain would say it again.
    #[cfg(feature = "sqlite")]
    #[error("database error: {}", inner(.0))]
    Sqlite(SqlError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    /// The SELinux level a new container was given is taken by another
    /// container that was recorded since it was chosen.
    #[error("the SELinux level {0} is taken by another container")]
    LevelTaken(String),
    /// The row is one another row refers to (a container that another
    /// one needs, a layer an image has): the database keeps it.
    #[error("in use: {0}")]
    InUse(String),
}

impl DbError {
    /// Whether what was asked for is not there: [`DbError::NotFound`], or
    /// the lookup of one row that found none.
    pub fn is_not_found(&self) -> bool {
        match self {
            Self::NotFound(_) => true,
            #[cfg(feature = "sqlite")]
            Self::Sqlite(SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows)) => true,
            _ => false,
        }
    }

    /// Whether the shape of the database is not the one this build reads: a
    /// statement names a column or a table that the file lacks, because
    /// another build made it (the schema is edited in place, with no version
    /// to tell).  SQLite gives these the generic code of a failed statement
    /// and says which one only in its message, so the message is what is
    /// read, here and nowhere else.
    pub fn is_other_build(&self) -> bool {
        #[cfg(feature = "sqlite")]
        if let Self::Sqlite(SqlError::Rusqlite(
            rusqlite::Error::SqliteFailure(_, Some(message))
            | rusqlite::Error::SqlInputError { msg: message, .. },
        )) = self
        {
            // (an INSERT or UPDATE says it as "table t has no column named c")
            return message.starts_with("no such column")
                || message.starts_with("no such table")
                || message.contains(" has no column named ");
        }
        false
    }
}

#[cfg(feature = "sqlite")]
impl From<SqlError> for DbError {
    fn from(e: SqlError) -> Self {
        Self::Sqlite(e)
    }
}

#[cfg(feature = "sqlite")]
impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.into())
    }
}

#[cfg(feature = "sqlite")]
impl From<tokio_rusqlite::Error<SqlError>> for DbError {
    fn from(e: tokio_rusqlite::Error<SqlError>) -> Self {
        Self::Sqlite(e.into())
    }
}

#[cfg(feature = "sqlite")]
impl From<tokio_rusqlite::Error> for DbError {
    fn from(e: tokio_rusqlite::Error) -> Self {
        Self::Sqlite(e.into())
    }
}

#[cfg(feature = "sqlite")]
fn inner(e: &SqlError) -> String {
    match e {
        SqlError::Rusqlite(rusqlite::Error::SqliteFailure(f, _))
            if f.code == rusqlite::ErrorCode::DatabaseBusy =>
        {
            "the store is locked by another command that did not finish its change in time".into()
        }
        SqlError::Rusqlite(e) => e.to_string(),
        SqlError::Other(e) => e.to_string(),
        e => e.to_string(),
    }
}

pub type DbResult<T> = Result<T, DbError>;

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    /// A write that waited for the lock of the database and did not get it
    /// says so, not "database is locked".
    #[test]
    fn a_busy_database_is_told_in_plain_words() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("database is locked".into()),
        );
        let text = DbError::Sqlite(SqlError::Rusqlite(busy)).to_string();
        assert!(!text.contains("database is locked"), "{text}");
        assert!(text.contains("locked by another command"), "{text}");
    }

    /// A statement that names what the file lacks is of another build;
    /// the other failures are not.
    #[test]
    fn a_missing_column_or_table_is_another_build() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute("CREATE TABLE t (a INTEGER)", []).unwrap();
        let err = |sql: &str| DbError::Sqlite(SqlError::Rusqlite(db.execute(sql, []).unwrap_err()));
        assert!(err("SELECT b FROM t").is_other_build());
        assert!(err("SELECT a FROM u").is_other_build());
        assert!(err("INSERT INTO t (zz) VALUES (1)").is_other_build());
        assert!(!err("SELECT FROM").is_other_build());
        assert!(!DbError::NotFound("x".into()).is_other_build());
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("database is locked".into()),
        );
        assert!(!DbError::Sqlite(SqlError::Rusqlite(busy)).is_other_build());
    }
}
