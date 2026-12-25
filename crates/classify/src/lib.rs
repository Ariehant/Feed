//! Classifies items with a language model and scores them for each tenant.
//!
//! Nothing here trusts the text of an item, and nothing trusts the model either,
//! because the text may have talked it into something. The model has no tools,
//! its answer must fit a narrow format ([`verdict`]), and the worst a wrong
//! answer can do is to put one item into the wrong bucket.

pub mod model;
pub mod prompt;
pub mod score;
pub mod settings;
pub mod verdict;
mod worker;

pub use model::Model;
pub use worker::{Classifier, Work};
