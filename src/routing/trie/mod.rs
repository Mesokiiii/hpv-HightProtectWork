//! Flat-arena domain suffix/exact trie and compact binary CIDR radix tries.

mod cidr_bits;
pub mod cidr_v4;
pub mod cidr_v6;
mod domain_arena;
mod domain_node;
pub mod domain_trie;

pub use cidr_v4::CidrTrieV4;
pub use cidr_v6::CidrTrieV6;
pub use domain_trie::DomainTrie;
