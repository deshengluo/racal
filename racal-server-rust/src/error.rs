//! Error type shared by the protocol, command and transport layers.
//!
//! Messages never contain request payload bytes, key material or other input
//! field contents: they are safe to write to logs.

use std::fmt;

/// Coarse error class used for log lines and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Frame,
    Field,
    UnsupportedCommand,
    Crypto,
    Config,
    Io,
    Internal,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Frame => "frame",
            Category::Field => "field",
            Category::UnsupportedCommand => "unsupported_command",
            Category::Crypto => "crypto",
            Category::Config => "config",
            Category::Io => "io",
            Category::Internal => "internal",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    category: Category,
    message: String,
}

impl Error {
    pub fn new(category: Category, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }

    pub fn frame(message: impl Into<String>) -> Self {
        Self::new(Category::Frame, message)
    }

    pub fn field(message: impl Into<String>) -> Self {
        Self::new(Category::Field, message)
    }

    pub fn unsupported_command() -> Self {
        Self::new(Category::UnsupportedCommand, "unsupported command")
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        Self::new(Category::Crypto, message)
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(Category::Config, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(Category::Io, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(Category::Internal, message)
    }

    pub fn category(&self) -> Category {
        self.category
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.category.as_str(), self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
