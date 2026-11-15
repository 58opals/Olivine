//! Checkpoint-descendant header graph. Every production insertion passes the
//! contextual validator; selection does not imply full block validation.

use std::{collections::BTreeMap, fmt};

use crate::{
    chainwork::Work,
    contextual::{self, Clock, Profile, Validator},
    hash::sha256d,
};

pub const MAX_HEADERS: usize = 65_536;
pub const MAX_BATCH: usize = 2_000;
pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub height: u32,
    pub hash: Hash,
    pub work: Work,
}

/// Net selected-chain change after one completely accepted batch. Detached
/// hashes run tip-to-fork; attached hashes run fork-to-tip, excluding the fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub added: usize,
    pub previous: Tip,
    pub selected: Tip,
    pub common_ancestor: Tip,
    pub detached: Vec<Hash>,
    pub attached: Vec<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Validation(contextual::Error),
    UnknownParent(Hash),
    HashCollision(Hash),
    InvalidWorkTarget,
    WorkOverflow,
    CapacityExceeded,
    BatchTooLarge { actual: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(error) => error.fmt(formatter),
            Self::UnknownParent(_) => {
                formatter.write_str("header parent is not a known checkpoint descendant")
            }
            Self::HashCollision(_) => {
                formatter.write_str("different header bytes reuse a known header hash")
            }
            Self::InvalidWorkTarget => formatter.write_str("invalid chainwork target"),
            Self::WorkOverflow => formatter.write_str("accumulated relative chainwork overflow"),
            Self::CapacityExceeded => {
                formatter.write_str("contextual header graph capacity exhausted")
            }
            Self::BatchTooLarge { actual } => write!(
                formatter,
                "header graph batch exceeds {MAX_BATCH} headers: {actual}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    header: [u8; 80],
    tip: Tip,
    parent: Option<usize>,
    validator: Validator,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    profile: Profile,
    context: [[u8; 80]; 11],
    nodes: Vec<Node>,
    indices: BTreeMap<Hash, usize>,
    selected: usize,
}

impl Chain {
    pub fn new(profile: Profile, context: &[[u8; 80]]) -> Result<Self, Error> {
        let validator = Validator::new(profile, context).map_err(Error::Validation)?;
        let context: [[u8; 80]; 11] = context.try_into().unwrap();
        let tip = Tip {
            height: validator.tip_height(),
            hash: validator.tip_hash(),
            work: Work::ZERO,
        };
        Ok(Self {
            profile,
            context,
            nodes: vec![Node {
                header: context[10],
                tip,
                parent: None,
                validator,
            }],
            indices: BTreeMap::from([(tip.hash, 0)]),
            selected: 0,
        })
    }

    pub const fn profile(&self) -> Profile {
        self.profile
    }

    pub const fn context(&self) -> &[[u8; 80]; 11] {
        &self.context
    }

    pub fn header_count(&self) -> usize {
        self.nodes.len() - 1
    }

    pub fn selected_tip(&self) -> Tip {
        self.nodes[self.selected].tip
    }

    /// The last 600-tick block of the selected Chipnet branch once it reaches
    /// the Faster Blocks threshold. `None` describes the legacy schedule.
    pub fn selected_chipnet_activation_height(&self) -> Option<u32> {
        self.nodes[self.selected]
            .validator
            .chipnet_activation_height()
    }

    /// The activation height of this known branch at the specified tip.
    /// `None` is returned for a legacy schedule or an unknown tip.
    pub fn chipnet_activation_height(&self, hash: &Hash) -> Option<u32> {
        self.indices
            .get(hash)
            .and_then(|index| self.nodes[*index].validator.chipnet_activation_height())
    }

    pub fn tip(&self, hash: &Hash) -> Option<Tip> {
        self.indices.get(hash).map(|index| self.nodes[*index].tip)
    }

    pub fn header(&self, hash: &Hash) -> Option<&[u8; 80]> {
        self.indices
            .get(hash)
            .map(|index| &self.nodes[*index].header)
    }

    /// Checkpoint first, selected tip last.
    pub fn selected_path(&self) -> Vec<Hash> {
        self.path_to(&self.selected_tip().hash)
            .expect("selected node belongs to the graph")
    }

    /// Durable insertion order preserves a downloaded side-branch frontier.
    pub(crate) fn latest_inserted_tip(&self) -> Tip {
        self.nodes
            .last()
            .expect("graph contains its checkpoint")
            .tip
    }

    pub(crate) fn path_to(&self, hash: &Hash) -> Option<Vec<Hash>> {
        let mut path = Vec::new();
        let mut current = Some(*self.indices.get(hash)?);
        while let Some(index) = current {
            path.push(self.nodes[index].tip.hash);
            current = self.nodes[index].parent;
        }
        path.reverse();
        Some(path)
    }

    /// Input parents must already exist, including earlier in this batch.
    /// Known identical headers are idempotent and never change tie selection.
    pub fn replay_batch(&mut self, headers: &[[u8; 80]]) -> Result<Update, Error> {
        self.insert_batch(headers, None)
    }

    pub fn admit_batch(
        &mut self,
        headers: &[[u8; 80]],
        clock: impl Into<Clock>,
    ) -> Result<Update, Error> {
        let clock = clock.into();
        // Check caller clock health even when the batch is empty or duplicate.
        self.nodes[0]
            .validator
            .clone()
            .admit_batch(&[], clock)
            .map_err(Error::Validation)?;
        self.insert_batch(headers, Some(clock))
    }

    pub(crate) fn insertion_headers(&self) -> impl Iterator<Item = &[u8; 80]> {
        self.nodes.iter().skip(1).map(|node| &node.header)
    }

    fn insert_batch(
        &mut self,
        headers: &[[u8; 80]],
        clock: Option<Clock>,
    ) -> Result<Update, Error> {
        if headers.len() > MAX_BATCH {
            return Err(Error::BatchTooLarge {
                actual: headers.len(),
            });
        }
        let mut staged = self.clone();
        let before = staged.header_count();
        for header in headers {
            staged.insert_header(*header, clock)?;
        }
        let update = staged.transition(self.selected, staged.header_count() - before);
        *self = staged;
        Ok(update)
    }

    fn insert_header(&mut self, header: [u8; 80], clock: Option<Clock>) -> Result<(), Error> {
        let hash = sha256d(&header);
        if let Some(index) = self.indices.get(&hash) {
            return if self.nodes[*index].header == header {
                Ok(())
            } else {
                Err(Error::HashCollision(hash))
            };
        }
        if self.header_count() == MAX_HEADERS {
            return Err(Error::CapacityExceeded);
        }
        let parent_hash: Hash = header[4..36].try_into().unwrap();
        let parent = *self
            .indices
            .get(&parent_hash)
            .ok_or(Error::UnknownParent(parent_hash))?;
        let mut validator = self.nodes[parent].validator.clone();
        match clock {
            Some(clock) => validator.admit_batch(&[header], clock),
            None => validator.replay_batch(&[header]),
        }
        .map_err(Error::Validation)?;
        let bits = u32::from_le_bytes(header[72..76].try_into().unwrap());
        let work = Work::from_compact(bits).map_err(|_| Error::InvalidWorkTarget)?;
        let accumulated = self.nodes[parent]
            .tip
            .work
            .checked_add(work)
            .ok_or(Error::WorkOverflow)?;
        self.insert_validated(Node {
            header,
            tip: Tip {
                height: validator.tip_height(),
                hash: validator.tip_hash(),
                work: accumulated,
            },
            parent: Some(parent),
            validator,
        });
        Ok(())
    }

    // All production calls reach this only after contextual validation and
    // checked work accumulation. Private synthetic tests exercise selection
    // here without claiming any synthetic node is an accepted PoW header.
    fn insert_validated(&mut self, node: Node) {
        let index = self.nodes.len();
        let hash = node.tip.hash;
        self.nodes.push(node);
        self.indices.insert(hash, index);
        if self.nodes[index].tip.work > self.nodes[self.selected].tip.work {
            self.selected = index;
        }
    }

    /// Opaque post-validation fixture for branch/maturity tests. The node
    /// bytes have no proof of work and must not be published to a store.
    #[cfg(test)]
    pub(crate) fn insert_chipnet_test_node(
        &mut self,
        parent: Hash,
        hash: Hash,
        work_increment: u64,
        activates: bool,
    ) -> Tip {
        assert!(!self.indices.contains_key(&hash));
        let parent = self.indices[&parent];
        let previous = &self.nodes[parent];
        let time = u32::from_le_bytes(previous.header[68..72].try_into().unwrap()) + 60;
        let validator = previous
            .validator
            .clone()
            .synthetic_chipnet_descendant(hash, time, activates);
        let mut header = [0; 80];
        header[4..36].copy_from_slice(&previous.tip.hash);
        header[68..72].copy_from_slice(&time.to_le_bytes());
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&work_increment.to_le_bytes());
        let tip = Tip {
            height: validator.tip_height(),
            hash,
            work: previous
                .tip
                .work
                .checked_add(Work::from_le_bytes(bytes))
                .unwrap(),
        };
        self.insert_validated(Node {
            header,
            tip,
            parent: Some(parent),
            validator,
        });
        tip
    }

    fn transition(&self, previous: usize, added: usize) -> Update {
        let mut old = previous;
        let mut new = self.selected;
        let mut detached = Vec::new();
        let mut attached = Vec::new();
        while old != new {
            if self.nodes[old].tip.height >= self.nodes[new].tip.height {
                detached.push(self.nodes[old].tip.hash);
                old = self.nodes[old].parent.unwrap();
            } else {
                attached.push(self.nodes[new].tip.hash);
                new = self.nodes[new].parent.unwrap();
            }
        }
        attached.reverse();
        Update {
            added,
            previous: self.nodes[previous].tip,
            selected: self.nodes[self.selected].tip,
            common_ancestor: self.nodes[old].tip,
            detached,
            attached,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod confirmation_conformance;
    mod reconciliation_conformance;

    fn initial() -> Chain {
        let context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/mainnet-970882-970892.headers.hex")
                .lines()
                .map(|line| {
                    std::array::from_fn(|index| {
                        u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap()
                    })
                })
                .collect();
        Chain::new(Profile::Mainnet, &context).unwrap()
    }

    // Selection-only synthetic nodes model the private post-validation
    // boundary. They never enter replay_batch/admit_batch, are not mined-header
    // integration evidence, and are never serializable accepted store fixtures.
    fn synthetic_node(chain: &mut Chain, parent: usize, id: u8, increment: u64) -> usize {
        let mut hash = [0; 32];
        hash[0] = id;
        synthetic_hash_node(chain, parent, hash, increment)
    }

    fn synthetic_hash_node(chain: &mut Chain, parent: usize, hash: Hash, increment: u64) -> usize {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&increment.to_le_bytes());
        let index = chain.nodes.len();
        chain.insert_validated(Node {
            header: [0; 80],
            tip: Tip {
                height: chain.nodes[parent].tip.height + 1,
                hash,
                work: chain.nodes[parent]
                    .tip
                    .work
                    .checked_add(Work::from_le_bytes(bytes))
                    .unwrap(),
            },
            parent: Some(parent),
            validator: chain.nodes[parent].validator.clone(),
        });
        index
    }

    #[test]
    fn known_branch_paths_match_independent_fork_and_historical_literals() {
        const PATHS: &str = include_str!("../tests/fixtures/sync-cursor-paths-v1.tsv");
        fn hash(hex: &str) -> Hash {
            std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        }
        fn named(id: &str) -> Hash {
            hash(
                PATHS
                    .lines()
                    .find(|line| line.starts_with(&format!("{id}\t")))
                    .unwrap()
                    .split('\t')
                    .nth(1)
                    .unwrap(),
            )
        }
        // Opaque post-validation graph-core inputs, never serialized/admitted.
        let mut synthetic = initial();
        synthetic.indices.clear();
        synthetic.nodes[0].tip.hash = named("synthetic-checkpoint");
        synthetic.indices.insert(named("synthetic-checkpoint"), 0);
        let main1 = synthetic_hash_node(&mut synthetic, 0, named("synthetic-main1"), 10);
        let main2 = synthetic_hash_node(&mut synthetic, main1, named("synthetic-main2"), 10);
        let side1 = synthetic_hash_node(&mut synthetic, 0, named("synthetic-side1"), 1);
        synthetic_hash_node(&mut synthetic, side1, named("synthetic-side2"), 1);
        assert_eq!(synthetic.selected, main2);
        assert_eq!(
            synthetic.latest_inserted_tip().hash,
            named("synthetic-side2")
        );
        let mut historical = initial();
        let headers: Vec<[u8; 80]> = include_str!("../tests/fixtures/mainnet-970893-970900.hex")
            .lines()
            .map(|s| std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()))
            .collect();
        historical.replay_batch(&headers).unwrap();
        let mut count = 0;
        for line in PATHS.lines().filter(|line| !line.starts_with('#')) {
            let f: Vec<_> = line.split('\t').collect();
            let graph = if f[0].starts_with("synthetic-") {
                &synthetic
            } else {
                &historical
            };
            let expected: Vec<_> = f[2].split(',').map(hash).collect();
            assert_eq!(graph.path_to(&hash(f[1])).unwrap(), expected, "{}", f[0]);
            count += 1;
        }
        assert_eq!(count, 10);
        assert!(historical.path_to(&[255; 32]).is_none());
    }

    #[test]
    fn synthetic_branch_core_keeps_equal_incumbent_and_selects_strictly_more_work() {
        let mut chain = initial();
        let a1 = synthetic_node(&mut chain, 0, 1, 5);
        let a2 = synthetic_node(&mut chain, a1, 2, 5);
        let b1 = synthetic_node(&mut chain, 0, 3, 5);
        let b2 = synthetic_node(&mut chain, b1, 4, 5);
        assert_eq!(chain.selected, a2);
        let b3 = synthetic_node(&mut chain, b2, 5, 1);
        assert_eq!(chain.selected, b3);
        let update = chain.transition(a2, 3);
        assert_eq!(update.common_ancestor, chain.nodes[0].tip);
        assert_eq!(
            update.detached,
            vec![chain.nodes[a2].tip.hash, chain.nodes[a1].tip.hash]
        );
        assert_eq!(
            update.attached,
            vec![
                chain.nodes[b1].tip.hash,
                chain.nodes[b2].tip.hash,
                chain.nodes[b3].tip.hash
            ]
        );
        let shorter = synthetic_node(&mut chain, 0, 6, 12);
        assert_eq!(chain.selected, shorter);
        assert!(chain.selected_tip().height < chain.nodes[b3].tip.height);
    }

    #[test]
    fn synthetic_equal_work_selection_is_reproduced_by_insertion_order() {
        let mut first = initial();
        let mut replayed = initial();
        for chain in [&mut first, &mut replayed] {
            let a = synthetic_node(chain, 0, 11, 9);
            let b = synthetic_node(chain, 0, 12, 9);
            assert_eq!(chain.selected, a);
            synthetic_node(chain, b, 13, 1);
        }
        assert_eq!(first.selected_tip(), replayed.selected_tip());
        assert_eq!(first.selected_path(), replayed.selected_path());
    }

    #[test]
    fn synthetic_chipnet_work_switches_activation_with_the_selected_branch() {
        let context: Vec<[u8; 80]> =
            include_str!("../tests/fixtures/chipnet-325617-325627.headers.hex")
                .lines()
                .map(|line| {
                    std::array::from_fn(|i| {
                        u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap()
                    })
                })
                .collect();
        let mut chain = Chain::new(Profile::Chipnet, &context).unwrap();
        let root = chain.selected_tip();
        let early = chain.insert_chipnet_test_node(root.hash, [1; 32], 5, true);
        let descended = chain.insert_chipnet_test_node(early.hash, [2; 32], 5, false);
        assert_eq!(chain.selected_tip(), descended);
        assert_eq!(chain.selected_chipnet_activation_height(), Some(325_628));
        let previous = chain.selected;

        let delayed = chain.insert_chipnet_test_node(root.hash, [3; 32], 11, false);
        assert_eq!(chain.selected_tip(), delayed);
        assert_eq!(chain.selected_chipnet_activation_height(), None);
        assert_eq!(
            chain.chipnet_activation_height(&descended.hash),
            Some(325_628)
        );
        let later = chain.insert_chipnet_test_node(delayed.hash, [4; 32], 1, true);
        assert_eq!(chain.selected_chipnet_activation_height(), Some(325_629));
        assert_eq!(chain.chipnet_activation_height(&delayed.hash), None);
        let update = chain.transition(previous, 2);
        assert_eq!(update.common_ancestor, root);
        assert_eq!(update.detached, [descended.hash, early.hash]);
        assert_eq!(update.attached, [delayed.hash, later.hash]);
    }
}
