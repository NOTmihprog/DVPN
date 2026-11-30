//! Anti-entropy summaries arrive in chunks, one datagram each (group records: `SyncMsg::Summary`,
//! LSAs: `RoutingMsg::Summary`). A chunk alone does not say what the other side lacks: a key that
//! is not in it may well be in another chunk. Answering every chunk as if it were the whole
//! summary sent nearly the whole database once per chunk, and the other side checked a signature
//! for every copy (v4.7.0: 0.1-1.5 s stalls of the receive loop on a node with 19 neighbours).
//!
//! So the chunks of one peer are put together into a round. Until the round is complete, a
//! chunk is answered only for the keys in it that the other side has older; what it lacks
//! entirely is sent once the round is complete:
//! - a chunk shorter than the full chunk size ends the round (senders put the short one last,
//!   and add one when the summary splits evenly: see `last_chunk`);
//! - a chunk that comes `ROUND_GAP` after the previous one starts a new round, and the previous
//!   one counts as complete (v4.7.0 senders whose summary splits evenly never send a short
//!   chunk: what they lack then follows one round later).
//!
//! A lost or late chunk only makes us send some records the other side has: never too few.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// The chunks of one summary go out back to back; rounds are tens of seconds apart.
pub const ROUND_GAP: Duration = Duration::from_secs(3);
/// A round nobody finished is forgotten after this (the peer went away).
const ROUND_FORGET: Duration = Duration::from_secs(600);
/// Bounds the memory one peer can make us spend: a round this large counts as complete.
const ROUND_MAX_ITEMS: usize = 16384;

struct Round<K> {
    at: Instant,
    items: HashMap<K, u64>,
}

/// Summary rounds in progress, by peer (and group, for records).
pub struct Rounds<P, K> {
    rounds: HashMap<P, Round<K>>,
}

impl<P, K> Default for Rounds<P, K> {
    fn default() -> Self {
        Rounds { rounds: HashMap::new() }
    }
}

/// What a chunk lets us answer: which of our items (key, version) the other side lacks or has
/// older, as far as we know now.
pub struct Answer<K> {
    chunk: HashMap<K, u64>,
    complete: Vec<HashMap<K, u64>>,
}

impl<K: Hash + Eq> Answer<K> {
    /// Whether to give our item `key` of version `ours`: the chunk has it older, or a complete
    /// round lacks it (what a round has older went with its own chunk).
    pub fn gives(&self, key: &K, ours: u64) -> bool {
        self.chunk.get(key).is_some_and(|t| *t < ours) || self.complete.iter().any(|c| !c.contains_key(key))
    }

    /// The chunk itself, for the keys the other side has newer (those are asked for at once).
    pub fn chunk(&self) -> &HashMap<K, u64> {
        &self.chunk
    }
}

impl<P: Hash + Eq + Clone, K: Hash + Eq + Copy> Rounds<P, K> {
    /// Takes in a chunk of `peer`'s summary; `size` is the full chunk size of that summary kind.
    pub fn chunk(&mut self, peer: P, items: &[(K, u64)], size: usize) -> Answer<K> {
        let now = Instant::now();
        self.rounds.retain(|_, r| now.duration_since(r.at) < ROUND_FORGET);
        let mut complete = Vec::new();
        if let Some(r) = self.rounds.get(&peer)
            && now.duration_since(r.at) >= ROUND_GAP
        {
            complete.push(self.rounds.remove(&peer).expect("just seen").items);
        }
        let chunk: HashMap<K, u64> = items.iter().copied().collect();
        let r = self.rounds.entry(peer.clone()).or_insert_with(|| Round { at: now, items: HashMap::new() });
        r.at = now;
        r.items.extend(chunk.iter().map(|(k, t)| (*k, *t)));
        if items.len() < size || r.items.len() >= ROUND_MAX_ITEMS {
            complete.push(self.rounds.remove(&peer).expect("just added").items);
        }
        Answer { chunk, complete }
    }
}

/// `items` split into summary chunks of `size`, the last one always shorter than `size` (an
/// empty one, or a repeat of the last item, if needed): that is how the other side knows the
/// summary is complete. One chunk even when there are no items: then the other side sends us
/// everything it has.
pub fn chunks<T: Clone>(items: &[T], size: usize) -> Vec<Vec<T>> {
    let mut out: Vec<Vec<T>> = items.chunks(size).map(|c| c.to_vec()).collect();
    match items.last() {
        None => out.push(Vec::new()),
        // an empty chunk would make a v4.7.0 node send us everything: repeat an item instead
        Some(last) if items.len().is_multiple_of(size) => out.push(vec![last.clone()]),
        Some(_) => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(n: u32) -> Vec<(u32, u64)> {
        (0..n).map(|k| (k, 1)).collect()
    }

    /// What `ours` gives the other side for its summary `theirs`, sent as `chunks`.
    fn give(ours: &[(u32, u64)], chunks: &[Vec<(u32, u64)>], rounds: &mut Rounds<u8, u32>) -> Vec<u32> {
        let mut out = Vec::new();
        for c in chunks {
            let a = rounds.chunk(7, c, 4);
            out.extend(ours.iter().filter(|(k, t)| a.gives(k, *t)).map(|(k, _)| *k));
        }
        out.sort();
        out
    }

    #[test]
    fn equal_summaries_give_nothing() {
        for n in [0, 1, 3, 4, 5, 8, 9] {
            let s = summary(n);
            assert_eq!(give(&s, &chunks(&s, 4), &mut Rounds::default()), Vec::<u32>::new(), "{n} items");
        }
    }

    #[test]
    fn missing_and_older_given_once() {
        let ours: Vec<_> = (0..10).map(|k| (k, 2)).collect();
        // they lack 3 and 9, have 5 older
        let theirs: Vec<_> = (0..10).filter(|k| *k != 3 && *k != 9).map(|k| (k, if k == 5 { 1 } else { 2 })).collect();
        assert_eq!(give(&ours, &chunks(&theirs, 4), &mut Rounds::default()), vec![3, 5, 9]);
        // an empty summary asks for everything
        assert_eq!(give(&ours, &chunks(&[], 4), &mut Rounds::default()).len(), 10);
    }

    #[test]
    fn even_split_of_an_old_sender_completes_with_the_next_round() {
        let ours: Vec<_> = (0..9).map(|k| (k, 1)).collect();
        let theirs = summary(8); // lacks 8; v4.7.0 sends two full chunks and no short one
        let old: Vec<Vec<_>> = theirs.chunks(4).map(|c| c.to_vec()).collect();
        let mut rounds = Rounds::default();
        assert!(give(&ours, &old, &mut rounds).is_empty());
        // the next round, ROUND_GAP later
        rounds.rounds.get_mut(&7).unwrap().at -= ROUND_GAP;
        assert_eq!(give(&ours, &old[..1], &mut rounds), vec![8]);
    }

    #[test]
    fn rounds_are_per_peer_and_bounded() {
        let mut r: Rounds<u8, u32> = Rounds::default();
        let full = summary(4);
        r.chunk(1, &full, 4);
        r.chunk(2, &full, 4);
        assert_eq!(r.rounds.len(), 2);
        r.chunk(1, &[], 4);
        assert_eq!(r.rounds.len(), 1);
        let big: Vec<_> = (0..ROUND_MAX_ITEMS as u32).map(|k| (k, 1)).collect();
        let a = r.chunk(3, &big, ROUND_MAX_ITEMS);
        assert!(!a.complete.is_empty() && !r.rounds.contains_key(&3));
    }
}
