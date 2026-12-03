use std::fmt;

/// A value broke the contract: a bad name, path, span, id or invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractError {
    what: &'static str,
    problem: String,
}

impl ContractError {
    pub(crate) fn new(what: &'static str, problem: impl Into<String>) -> Self {
        Self {
            what,
            problem: problem.into(),
        }
    }

    /// The type or field that was rejected.
    pub fn what(&self) -> &'static str {
        self.what
    }

    /// Why it was rejected.
    pub fn problem(&self) -> &str {
        &self.problem
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.what, self.problem)
    }
}

impl std::error::Error for ContractError {}
