//! Read-only composition of checked compilation and impact comparison.

use crate::error::EngineError;

use super::graph::{
    CompilationInput, CompiledProject, Compiler, CurrentCompilation, PreparedCompilationInput,
};
use super::impact::{ChangeImpact, compare_projects};
use keelume_model::Sha256Digest;
use std::{borrow::Cow, collections::BTreeSet, sync::Arc};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateComparison {
    pub candidate: CompiledProject,
    pub impact: ChangeImpact,
}

/// Thin read-only facade over one current compiled snapshot.
#[derive(Clone, Debug)]
pub struct Engine {
    pub(crate) current: CompiledProject,
    semantic_inventory: Option<Arc<BTreeSet<Sha256Digest>>>,
}

impl Engine {
    pub fn from_input(input: CompilationInput) -> Result<Self, EngineError> {
        Ok(Self {
            current: Compiler::compile(input)?,
            semantic_inventory: None,
        })
    }

    pub fn from_prepared(input: PreparedCompilationInput) -> Result<Self, EngineError> {
        let (input, inventory) = input.into_parts();
        Ok(Self {
            current: Compiler::compile(input)?,
            semantic_inventory: Some(Arc::new(inventory)),
        })
    }

    /// Reuse only pure compilation of the complete identical typed input,
    /// including inactive history and selection. The caller must independently
    /// acquire and validate its new source and lifecycle facts. The boolean
    /// reports whether the compilation was reused, not source validity.
    pub fn recompile(self, input: CompilationInput) -> Result<(Self, bool), EngineError> {
        self.recompile_with_inventory(input, None)
    }

    pub fn recompile_prepared(
        self,
        input: PreparedCompilationInput,
    ) -> Result<(Self, bool), EngineError> {
        let (input, inventory) = input.into_parts();
        self.recompile_with_inventory(input, Some(Arc::new(inventory)))
    }

    fn recompile_with_inventory(
        mut self,
        input: CompilationInput,
        inventory: Option<Arc<BTreeSet<Sha256Digest>>>,
    ) -> Result<(Self, bool), EngineError> {
        if self.current.input == input {
            if self.semantic_inventory.is_none() {
                self.semantic_inventory = inventory;
            }
            Ok((self, true))
        } else {
            Ok((
                Self {
                    current: Compiler::compile(input)?,
                    semantic_inventory: inventory,
                },
                false,
            ))
        }
    }

    pub(crate) fn declaration_semantic_inventory(
        &self,
    ) -> Result<Cow<'_, BTreeSet<Sha256Digest>>, EngineError> {
        match &self.semantic_inventory {
            Some(inventory) => Ok(Cow::Borrowed(inventory)),
            None => self.current.input.semantic_inventory().map(Cow::Owned),
        }
    }

    pub fn compiled(&self) -> &CompiledProject {
        &self.current
    }

    /// Release the full catalog after all demanded owner folds have consumed it.
    /// This does not make the current result a mutation or freshness capability.
    pub fn into_current(self) -> Result<CurrentCompilation, EngineError> {
        CurrentCompilation::from_compiled(self.current)
    }

    /// Move the complete catalog to another checked producer while preserving
    /// compact current facts. Only selected declarations are copied; no full
    /// catalog clone or second compilation is needed for a multi-family read.
    pub fn into_read_parts(self) -> Result<(CurrentCompilation, CompilationInput), EngineError> {
        CurrentCompilation::split_compiled(self.current)
    }

    /// Earlier requested producers still receive the catalog if compact-output
    /// encoding fails. Callers preserve the original error propagation order.
    pub fn into_read_parts_deferred(
        self,
    ) -> (Result<CurrentCompilation, EngineError>, CompilationInput) {
        CurrentCompilation::split_compiled_deferred(self.current)
    }

    /// Transfer the complete typed input to another owner and discard this
    /// Engine's graph. The returned input is not a new compilation proof.
    pub fn into_input(self) -> CompilationInput {
        self.current.input
    }

    /// Compare two checked Engines without compiling the candidate a second time.
    pub fn compare_compiled(&self, candidate: &Self) -> ChangeImpact {
        compare_projects(&self.current, &candidate.current)
    }

    pub fn compare(&self, input: CompilationInput) -> Result<CandidateComparison, EngineError> {
        let candidate = Compiler::compile(input)?;
        let impact = compare_projects(&self.current, &candidate);
        Ok(CandidateComparison { candidate, impact })
    }
}
