use {
    crate::{broadcast_stage::BroadcastStage, retransmit_stage::RetransmitStage},
    agave_feature_set::{self as feature_set},
    agave_votor_messages::ax::relays,
    itertools::Either,
    lazy_lru::LruCache,
    rand::{Rng, RngCore, SeedableRng, seq::SliceRandom},
    rand_chacha::{ChaCha8Rng, ChaChaRng},
    solana_clock::{Epoch, Slot},
    solana_cluster_type::ClusterType,
    solana_gossip::{
        cluster_info::ClusterInfo,
        contact_info::{ContactInfo as GossipContactInfo, Protocol},
        crds::GossipRoute,
        crds_data::CrdsData,
        crds_gossip_pull::CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS,
        crds_value::CrdsValue,
        weighted_shuffle::WeightedShuffle,
    },
    solana_keypair::Keypair,
    solana_ledger::shred::{
        DATA_SHREDS_PER_FEC_BLOCK, ShredId, ShredType, filter::check_feature_activation_from_bank,
    },
    solana_native_token::LAMPORTS_PER_SOL,
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    solana_signer::Signer,
    solana_time_utils::timestamp,
    std::{
        any::TypeId,
        cell::RefCell,
        cmp::Ordering,
        collections::{HashMap, HashSet},
        iter::repeat_with,
        marker::PhantomData,
        net::SocketAddr,
        sync::{
            Arc, OnceLock, RwLock,
            atomic::{AtomicU64, Ordering as AtomicOrdering},
        },
        time::{Duration, Instant},
    },
    thiserror::Error,
};

thread_local! {
    static THREAD_LOCAL_WEIGHTED_SHUFFLE: RefCell<WeightedShuffle> = RefCell::new(
        WeightedShuffle::new::<[u64; 0]>("get_retransmit_addrs", []),
    );
}

pub(crate) const DATA_PLANE_FANOUT: usize = 200;
pub(crate) const MAX_NUM_TURBINE_HOPS: usize = 4;

// PoC (white paper 2.2): a slice of Rotor is one erasure batch, and its Γ
// shreds are the batch's data and coding shreds.
const _: () = assert!(relays::RELAYS == 2 * DATA_SHREDS_PER_FEC_BLOCK);
// Relay lists kept per set of cluster nodes, one per slice.
const ROTOR_RELAYS_CACHE_CAPACITY: usize = 4096;

/// PoC counters for Rotor, read by tests: shreds the leader sent to their
/// relay, shreds the leader sent to everybody as its own relay, shreds a
/// relay sent to everybody, and shreds a node received without being their
/// relay (which it passes on to nobody).
pub static ROTOR_SHREDS_SENT_TO_RELAY: AtomicU64 = AtomicU64::new(0);
pub static ROTOR_SHREDS_LEADER_WAS_RELAY: AtomicU64 = AtomicU64::new(0);
pub static ROTOR_SHREDS_RELAYED: AtomicU64 = AtomicU64::new(0);
pub static ROTOR_SHREDS_NOT_RELAYED: AtomicU64 = AtomicU64::new(0);

/// PoC (white paper 2.2): how the shreds of a slot travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dissemination {
    /// Agave's tree: every node passes a shred on to its children.
    Turbine,
    /// Rotor: the leader sends each shred to one relay, which sends it to
    /// every other node, the next leader first.
    Rotor { next_leader: Option<Pubkey> },
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("Loopback from slot leader: {leader}, shred: {shred:?}")]
    Loopback { leader: Pubkey, shred: ShredId },
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum NodeId {
    // TVU node obtained through gossip (staked or not).
    ContactInfo(ContactInfo),
    // Staked node with no contact-info in gossip table.
    Pubkey(Pubkey),
}

// A lite version of gossip ContactInfo local to turbine where we only hold on
// to a few necessary fields from gossip ContactInfo.
#[derive(Clone, Debug)]
pub(crate) struct ContactInfo {
    pubkey: Pubkey,
    wallclock: u64,
    tvu_udp: Option<SocketAddr>,
}

pub struct Node {
    node: NodeId,
    stake: u64,
}

pub struct ClusterNodes<T> {
    pubkey: Pubkey, // The local node itself.
    // All staked nodes + other known tvu-peers + the node itself;
    // sorted by (stake, pubkey) in descending order.
    nodes: Vec<Node>,
    // Reverse index from nodes pubkey to their index in self.nodes.
    index: HashMap<Pubkey, /*index:*/ usize>,
    // Shuffles by weights = stakes
    weighted_shuffle: WeightedShuffle,
    use_cha_cha_8: bool,
    // PoC: who is behind each address shreds are sent to; built on first use.
    tvu_addr_index: OnceLock<HashMap<SocketAddr, Pubkey>>,
    // PoC (Rotor): stakes of the staked nodes, which are the first entries
    // of `nodes` and the same on every node of the cluster.
    rotor_stakes: Vec<u64>,
    // PoC (Rotor): the relays of the slices seen lately.
    rotor_relays: RwLock<LruCache<(Slot, /*slice:*/ u32, /*leader:*/ Pubkey), [u16; relays::RELAYS]>>,
    _phantom: PhantomData<T>,
}

// Cache entries are wrapped in Arc<OnceLock<...>>, so that, when needed, only
// one single thread initializes the entry for the epoch without holding a lock
// on the entire cache.
type LruCacheOnce<K, V> = RwLock<LruCache<K, Arc<OnceLock<V>>>>;

pub struct ClusterNodesCache<T> {
    cache: LruCacheOnce<Epoch, (/*as of:*/ Instant, Arc<ClusterNodes<T>>)>,
    ttl: Duration, // Time to live.
}

impl Node {
    #[inline]
    fn pubkey(&self) -> &Pubkey {
        match &self.node {
            NodeId::Pubkey(pubkey) => pubkey,
            NodeId::ContactInfo(node) => node.pubkey(),
        }
    }

    #[inline]
    fn contact_info(&self) -> Option<&ContactInfo> {
        match &self.node {
            NodeId::Pubkey(_) => None,
            NodeId::ContactInfo(node) => Some(node),
        }
    }

    #[inline]
    fn contact_info_mut(&mut self) -> Option<&mut ContactInfo> {
        match &mut self.node {
            NodeId::Pubkey(_) => None,
            NodeId::ContactInfo(node) => Some(node),
        }
    }
}

impl ContactInfo {
    #[inline]
    pub(crate) fn pubkey(&self) -> &Pubkey {
        &self.pubkey
    }

    #[inline]
    pub(crate) fn wallclock(&self) -> u64 {
        self.wallclock
    }

    #[inline]
    pub(crate) fn tvu(&self, protocol: Protocol) -> Option<SocketAddr> {
        match protocol {
            Protocol::QUIC => None,
            Protocol::UDP => self.tvu_udp,
        }
    }

    // Removes respective TVU address from the ContactInfo so that no more
    // shreds are sent to that socket address.
    #[inline]
    fn remove_tvu_addr(&mut self, protocol: Protocol) {
        match protocol {
            Protocol::QUIC => {}
            Protocol::UDP => {
                self.tvu_udp = None;
            }
        }
    }
}

impl<T> ClusterNodes<T> {
    pub(crate) fn submit_metrics(&self, name: &'static str, now: u64) {
        let mut epoch_stakes = 0;
        let mut num_nodes_dead = 0;
        let mut num_nodes_staked = 0;
        let mut num_nodes_stale = 0;
        let mut stake_dead = 0;
        let mut stake_stale = 0;
        for node in &self.nodes {
            epoch_stakes += node.stake;
            if node.stake != 0u64 {
                num_nodes_staked += 1;
            }
            match node.contact_info().map(ContactInfo::wallclock) {
                None => {
                    num_nodes_dead += 1;
                    stake_dead += node.stake;
                }
                Some(wallclock) => {
                    let age = now.saturating_sub(wallclock);
                    if age > CRDS_GOSSIP_PULL_CRDS_TIMEOUT_MS {
                        num_nodes_stale += 1;
                        stake_stale += node.stake;
                    }
                }
            }
        }
        num_nodes_stale += num_nodes_dead;
        stake_stale += stake_dead;
        datapoint_info!(
            name,
            ("epoch_stakes", epoch_stakes / LAMPORTS_PER_SOL, i64),
            ("num_nodes", self.nodes.len(), i64),
            ("num_nodes_dead", num_nodes_dead, i64),
            ("num_nodes_staked", num_nodes_staked, i64),
            ("num_nodes_stale", num_nodes_stale, i64),
            ("stake_dead", stake_dead / LAMPORTS_PER_SOL, i64),
            ("stake_stale", stake_stale / LAMPORTS_PER_SOL, i64),
        );
    }
}

/// Encapsulates the possible RNG implementations for turbine.
/// This was implemented for the transition from ChaCha20 to ChaCha8.
enum TurbineRng {
    Legacy(ChaChaRng),
    ChaCha8(ChaCha8Rng),
}

impl TurbineRng {
    /// Create a new seeded TurbineRng of the correct implementation
    fn new_seeded(leader: &Pubkey, shred: &ShredId, use_cha_cha_8: bool) -> Self {
        let seed = shred.seed(leader);
        if use_cha_cha_8 {
            TurbineRng::ChaCha8(ChaCha8Rng::from_seed(seed))
        } else {
            TurbineRng::Legacy(ChaChaRng::from_seed(seed))
        }
    }
}

impl RngCore for TurbineRng {
    fn next_u32(&mut self) -> u32 {
        match self {
            TurbineRng::Legacy(cha_cha20_rng) => cha_cha20_rng.next_u32(),
            TurbineRng::ChaCha8(cha_cha8_rng) => cha_cha8_rng.next_u32(),
        }
    }

    fn next_u64(&mut self) -> u64 {
        match self {
            TurbineRng::Legacy(cha_cha20_rng) => cha_cha20_rng.next_u64(),
            TurbineRng::ChaCha8(cha_cha8_rng) => cha_cha8_rng.next_u64(),
        }
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        match self {
            TurbineRng::Legacy(cha_cha20_rng) => cha_cha20_rng.fill_bytes(dest),
            TurbineRng::ChaCha8(cha_cha8_rng) => cha_cha8_rng.fill_bytes(dest),
        }
    }
}

impl ClusterNodes<BroadcastStage> {
    pub fn new(
        cluster_info: &ClusterInfo,
        cluster_type: ClusterType,
        stakes: &HashMap<Pubkey, u64>,
        use_cha_cha_8: bool,
    ) -> Self {
        new_cluster_nodes(cluster_info, cluster_type, stakes, use_cha_cha_8)
    }

    pub(crate) fn get_broadcast_peer(&self, shred: &ShredId) -> Option<&ContactInfo> {
        let mut rng = TurbineRng::new_seeded(&self.pubkey, shred, self.use_cha_cha_8);
        let index = self.weighted_shuffle.first(&mut rng)?;
        self.nodes[index].contact_info()
    }
}

impl<T> ClusterNodes<T> {
    /// PoC (white paper 5.3): the node behind the address `addr` that shreds
    /// are sent to, needed to pick the MAC key for it.
    pub fn node_at_tvu_addr(&self, addr: &SocketAddr) -> Option<Pubkey> {
        self.tvu_addr_index
            .get_or_init(|| {
                self.nodes
                    .iter()
                    .filter_map(|node| {
                        let contact_info = node.contact_info()?;
                        Some((contact_info.tvu(Protocol::UDP)?, *contact_info.pubkey()))
                    })
                    .collect()
            })
            .get(addr)
            .copied()
    }
}

/// PoC (Rotor): how the shreds of `slot` travel, and under Rotor the leader
/// of the next leader window, who is sent every shred first.
pub fn dissemination_for_slot(
    alpenglow_enabled: bool,
    leader_schedule_cache: &solana_ledger::leader_schedule_cache::LeaderScheduleCache,
    working_bank: &Bank,
    slot: Slot,
) -> Dissemination {
    if !alpenglow_enabled {
        return Dissemination::Turbine;
    }
    let next_window = slot.saturating_add(solana_leader_schedule::NUM_CONSECUTIVE_LEADER_SLOTS.get() as Slot);
    let next_leader = leader_schedule_cache
        .slot_leader_at(next_window, Some(working_bank))
        .map(|leader| leader.id);
    Dissemination::Rotor { next_leader }
}

// PoC: Rotor, the block dissemination of Alpenglow (white paper 2.2).
//
// "For any given slice, the leader sends each shred directly to a
// corresponding node selected as shred relay. We sample relays for every
// slice. [...] Each relay then broadcasts its shred to all nodes that still
// need it, i.e., all nodes except for the leader and itself, in decreasing
// stake order. As a minor optimization, all shred relays send their shred to
// the next leader first."
//
// A slice is an erasure batch here: 32 data and 32 coding shreds, any 32 of
// which rebuild it (γ = 32, Γ = 64). The relays of a slice are sampled by
// stake with the paper's partition sampling (section 6.1), from a seed every
// node can compute. The leader takes part in the sampling like any other
// validator; for a shred it is the relay of, it sends to everybody itself.
impl<T> ClusterNodes<T> {
    // The relay of the shred as an index into self.nodes. None if no node
    // has stake, or there are more staked nodes than the sampling supports.
    fn rotor_relay_index(&self, leader: &Pubkey, shred: &ShredId) -> Option<usize> {
        let (slot, index, shred_type) = (shred.slot(), shred.index(), shred.shred_type());
        // Shred indexes of both kinds run from the first index of their
        // erasure batch, which is a multiple of the batch's data shreds.
        let slice = index / DATA_SHREDS_PER_FEC_BLOCK as u32;
        let position = index as usize % DATA_SHREDS_PER_FEC_BLOCK
            + match shred_type {
                ShredType::Data => 0,
                ShredType::Code => DATA_SHREDS_PER_FEC_BLOCK,
            };
        let key = (slot, slice, *leader);
        if let Some(relays) = self.rotor_relays.read().unwrap().get(&key) {
            return Some(usize::from(relays[position]));
        }
        let seed = relays::slice_seed(slot, slice, &leader.to_bytes());
        let relays = relays::sample_relays(&seed, &self.rotor_stakes)?;
        self.rotor_relays.write().unwrap().put(key, relays);
        Some(usize::from(relays[position]))
    }

    /// The relay of the shred under Rotor. None if there is no stake to
    /// sample relays by, in which case Agave's tree is used.
    pub fn rotor_relay(&self, leader: &Pubkey, shred: &ShredId) -> Option<Pubkey> {
        let relay = self.rotor_relay_index(leader, shred)?;
        Some(*self.nodes[relay].pubkey())
    }

    // Everybody a relay (this node) sends a shred to: all nodes except the
    // leader and itself, the next leader first and then by decreasing stake,
    // which is the order of self.nodes.
    fn rotor_recipients<'a>(
        &'a self,
        leader: &'a Pubkey,
        next_leader: Option<&'a Pubkey>,
        socket_addr_space: &'a SocketAddrSpace,
    ) -> impl Iterator<Item = (Pubkey, SocketAddr)> + 'a {
        let next_leader = next_leader.filter(|node| *node != leader && *node != &self.pubkey);
        let first = next_leader.and_then(|node| self.nodes.get(*self.index.get(node)?));
        let rest = self.nodes.iter().filter(move |node| {
            let pubkey = node.pubkey();
            pubkey != leader && pubkey != &self.pubkey && Some(pubkey) != next_leader
        });
        first.into_iter().chain(rest).filter_map(move |node| {
            let node = node.contact_info()?;
            let addr = node.tvu(Protocol::UDP)?;
            (!addr.is_ipv6() && socket_addr_space.check(&addr)).then_some((*node.pubkey(), addr))
        })
    }
}

impl ClusterNodes<BroadcastStage> {
    /// Where the leader (this node) sends the shred under Rotor: to the
    /// shred's relay, or to everybody when the leader is the relay itself.
    /// None if there is no stake to sample relays by.
    pub(crate) fn get_rotor_broadcast_peers(
        &self,
        shred: &ShredId,
        next_leader: Option<&Pubkey>,
        socket_addr_space: &SocketAddrSpace,
    ) -> Option<Vec<(Pubkey, SocketAddr)>> {
        let relay = &self.nodes[self.rotor_relay_index(&self.pubkey, shred)?];
        if relay.pubkey() == &self.pubkey {
            ROTOR_SHREDS_LEADER_WAS_RELAY.fetch_add(1, AtomicOrdering::Relaxed);
            return Some(
                self.rotor_recipients(&self.pubkey, next_leader, socket_addr_space)
                    .collect(),
            );
        }
        let peer = relay.contact_info().and_then(|node| {
            let addr = node.tvu(Protocol::UDP)?;
            (!addr.is_ipv6() && socket_addr_space.check(&addr)).then_some((*node.pubkey(), addr))
        });
        ROTOR_SHREDS_SENT_TO_RELAY.fetch_add(1, AtomicOrdering::Relaxed);
        Some(peer.into_iter().collect())
    }
}

impl ClusterNodes<RetransmitStage> {
    /// Who this node passes the shred on to: under Rotor everybody if it is
    /// the shred's relay and nobody otherwise.
    pub fn get_dissemination_addrs(
        &self,
        slot_leader: &Pubkey,
        shred: &ShredId,
        dissemination: &Dissemination,
        socket_addr_space: &SocketAddrSpace,
    ) -> Result<(/*root_distance:*/ u8, Vec<SocketAddr>), Error> {
        let turbine = || {
            self.get_retransmit_addrs(slot_leader, shred, DATA_PLANE_FANOUT, socket_addr_space)
        };
        let Dissemination::Rotor { next_leader } = dissemination else {
            return turbine();
        };
        if slot_leader == &self.pubkey {
            return Err(Error::Loopback {
                leader: *slot_leader,
                shred: *shred,
            });
        }
        let Some(relay) = self.rotor_relay_index(slot_leader, shred) else {
            return turbine();
        };
        if self.nodes[relay].pubkey() != &self.pubkey {
            return Ok((1, Vec::new()));
        }
        let addrs = self
            .rotor_recipients(slot_leader, next_leader.as_ref(), socket_addr_space)
            .map(|(_, addr)| addr)
            .collect();
        Ok((0, addrs))
    }

    pub fn get_retransmit_addrs(
        &self,
        slot_leader: &Pubkey,
        shred: &ShredId,
        fanout: usize,
        socket_addr_space: &SocketAddrSpace,
    ) -> Result<(/*root_distance:*/ u8, Vec<SocketAddr>), Error> {
        // Exclude slot leader from list of nodes.
        if slot_leader == &self.pubkey {
            return Err(Error::Loopback {
                leader: *slot_leader,
                shred: *shred,
            });
        }
        THREAD_LOCAL_WEIGHTED_SHUFFLE.with_borrow_mut(|weighted_shuffle| {
            weighted_shuffle.clone_from(&self.weighted_shuffle);
            if let Some(index) = self.index.get(slot_leader) {
                weighted_shuffle.remove_index(*index);
            }
            let mut rng = TurbineRng::new_seeded(slot_leader, shred, self.use_cha_cha_8);
            let (index, peers) = get_retransmit_peers(
                fanout,
                |k| self.nodes[k].pubkey() == &self.pubkey,
                weighted_shuffle.shuffle(&mut rng),
            );
            let protocol = get_broadcast_protocol(shred);
            let peers = peers
                .filter_map(|k| self.nodes[k].contact_info()?.tvu(protocol))
                .filter(|addr| !addr.is_ipv6() && socket_addr_space.check(addr))
                .collect();
            let root_distance = get_root_distance(index, fanout);
            Ok((root_distance, peers))
        })
    }

    // Returns the parent node in the turbine broadcast tree.
    // Returns None if the node is the root of the tree or if it is not staked.
    pub(crate) fn get_retransmit_parent(
        &self,
        leader: &Pubkey,
        shred: &ShredId,
        fanout: usize,
    ) -> Result<Option<Pubkey>, Error> {
        // Exclude slot leader from list of nodes.
        if leader == &self.pubkey {
            return Err(Error::Loopback {
                leader: *leader,
                shred: *shred,
            });
        }
        // Unstaked nodes' position in the turbine tree is not deterministic
        // and depends on gossip propagation of contact-infos. Therefore, if
        // this node is not staked return None.
        {
            // dedup_tvu_addrs might exclude a non-staked node from self.nodes
            // due to duplicate socket/IP addresses.
            let Some(&index) = self.index.get(&self.pubkey) else {
                return Ok(None);
            };
            if self.nodes[index].stake == 0 {
                return Ok(None);
            }
        }
        let mut weighted_shuffle = self.weighted_shuffle.clone();
        if let Some(index) = self.index.get(leader).copied() {
            weighted_shuffle.remove_index(index);
        }

        let mut rng = TurbineRng::new_seeded(leader, shred, self.use_cha_cha_8);
        // Only need shuffled nodes until this node itself.
        let nodes: Vec<_> = weighted_shuffle
            .shuffle(&mut rng)
            .map(|index| &self.nodes[index])
            .take_while(|node| node.pubkey() != &self.pubkey)
            .collect();
        let parent = get_retransmit_parent(fanout, nodes.len(), &nodes);
        Ok(parent.map(Node::pubkey).copied())
    }
}

pub fn new_cluster_nodes<T: 'static>(
    cluster_info: &ClusterInfo,
    cluster_type: ClusterType,
    stakes: &HashMap<Pubkey, u64>,
    use_cha_cha_8: bool,
) -> ClusterNodes<T> {
    let self_pubkey = cluster_info.id();
    let nodes = get_nodes(cluster_info, cluster_type, stakes);
    let index: HashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(ix, node)| (*node.pubkey(), ix))
        .collect();
    let broadcast = TypeId::of::<T>() == TypeId::of::<BroadcastStage>();
    let rotor_stakes = nodes
        .iter()
        .map(|node| node.stake)
        .take_while(|stake| *stake > 0)
        .collect();
    let stakes = nodes.iter().map(|node| node.stake);
    let mut weighted_shuffle = WeightedShuffle::new("cluster-nodes", stakes);
    if broadcast {
        weighted_shuffle.remove_index(index[&self_pubkey]);
    }
    ClusterNodes {
        pubkey: self_pubkey,
        nodes,
        index,
        weighted_shuffle,
        _phantom: PhantomData,
        use_cha_cha_8,
        tvu_addr_index: OnceLock::new(),
        rotor_stakes,
        rotor_relays: RwLock::new(LruCache::new(ROTOR_RELAYS_CACHE_CAPACITY)),
    }
}

// All staked nodes + other known tvu-peers + the node itself;
// sorted by (stake, pubkey) in descending order.
fn get_nodes(
    cluster_info: &ClusterInfo,
    cluster_type: ClusterType,
    stakes: &HashMap<Pubkey, u64>,
) -> Vec<Node> {
    let self_pubkey = cluster_info.id();
    let should_dedup_tvu_addrs = match cluster_type {
        ClusterType::Development => false,
        ClusterType::Devnet | ClusterType::Testnet | ClusterType::MainnetBeta => true,
    };
    let mut nodes: Vec<Node> = std::iter::once({
        // The local node itself.
        let stake = stakes.get(&self_pubkey).copied().unwrap_or_default();
        let node = ContactInfo::from(&cluster_info.my_contact_info());
        let node = NodeId::from(node);
        Node { node, stake }
    })
    // All known tvu-peers from gossip.
    .chain(
        cluster_info
            .tvu_peers(|node| ContactInfo::from(node))
            .into_iter()
            .map(|node| {
                let stake = stakes.get(node.pubkey()).copied().unwrap_or_default();
                let node = NodeId::from(node);
                Node { node, stake }
            }),
    )
    // All staked nodes.
    .chain(
        stakes
            .iter()
            .filter(|(_, stake)| **stake > 0)
            .map(|(&pubkey, &stake)| Node {
                node: NodeId::from(pubkey),
                stake,
            }),
    )
    .collect();
    sort_and_dedup_nodes(&mut nodes);
    if should_dedup_tvu_addrs {
        dedup_tvu_addrs(&mut nodes);
    };
    nodes
}

// Sorts nodes by highest stakes first and dedups by pubkey.
fn sort_and_dedup_nodes(nodes: &mut Vec<Node>) {
    nodes.sort_unstable_by(|a, b| cmp_nodes_stake(b, a));
    // dedup_by keeps the first of consecutive elements which compare equal.
    // Because if all else are equal above sort puts NodeId::ContactInfo before
    // NodeId::Pubkey, this will keep nodes with contact-info.
    nodes.dedup_by(|a, b| a.pubkey() == b.pubkey());
}

// Compares nodes by stake and tie breaks by pubkeys.
// For the same pubkey, NodeId::ContactInfo is considered > NodeId::Pubkey.
#[inline]
fn cmp_nodes_stake(a: &Node, b: &Node) -> Ordering {
    a.stake
        .cmp(&b.stake)
        .then_with(|| a.pubkey().cmp(b.pubkey()))
        .then_with(|| match (&a.node, &b.node) {
            (NodeId::ContactInfo(_), NodeId::ContactInfo(_)) => Ordering::Equal,
            (NodeId::ContactInfo(_), NodeId::Pubkey(_)) => Ordering::Greater,
            (NodeId::Pubkey(_), NodeId::ContactInfo(_)) => Ordering::Less,
            (NodeId::Pubkey(_), NodeId::Pubkey(_)) => Ordering::Equal,
        })
}

/// If set > 1 it allows the nodes to run behind a NAT.
/// This usecase is currently not supported.
const MAX_NUM_NODES_PER_IP_ADDRESS: usize = 1;

/// Dedups socket addresses so that if there are 2 nodes in the cluster with the
/// same TVU socket-addr, we only send shreds to one of them.
/// Additionally limits number of nodes at the same IP address to 1
fn dedup_tvu_addrs(nodes: &mut Vec<Node>) {
    const TVU_PROTOCOLS: [Protocol; 1] = [Protocol::UDP];
    let capacity = nodes.len().saturating_mul(2);
    // Tracks (Protocol, SocketAddr) tuples already observed.
    let mut addrs = HashSet::with_capacity(capacity);
    // Maps IP addresses to number of nodes at that IP address.
    let mut counts = HashMap::with_capacity(capacity);
    nodes.retain_mut(|node| {
        let node_stake = node.stake;
        let Some(node) = node.contact_info_mut() else {
            // Need to keep staked identities without gossip ContactInfo for
            // deterministic shuffle.
            return node_stake > 0u64;
        };
        // Dedup socket addresses and limit nodes at same IP address.
        for protocol in TVU_PROTOCOLS {
            let Some(addr) = node.tvu(protocol) else {
                continue;
            };
            let count: usize = *counts
                .entry((protocol, addr.ip()))
                .and_modify(|count| *count += 1)
                .or_insert(1);
            if !addrs.insert((protocol, addr)) || count > MAX_NUM_NODES_PER_IP_ADDRESS {
                // Remove the respective TVU address so that no more shreds are
                // sent to this socket address.
                node.remove_tvu_addr(protocol);
            }
        }
        // Always keep staked nodes for deterministic shuffle,
        // but drop non-staked nodes if they have no valid TVU address.
        node_stake > 0u64
            || TVU_PROTOCOLS
                .into_iter()
                .any(|protocol| node.tvu(protocol).is_some())
    })
}

// root     : [0]
// 1st layer: [1, 2, ..., fanout]
// 2nd layer: [[fanout + 1, ..., fanout * 2],
//             [fanout * 2 + 1, ..., fanout * 3],
//             ...
//             [fanout * fanout + 1, ..., fanout * (fanout + 1)]]
// 3rd layer: ...
// ...
// The leader node broadcasts shreds to the root node.
// The root node retransmits the shreds to all nodes in the 1st layer.
// Each other node retransmits shreds to fanout many nodes in the next layer.
// For example the node k in the 1st layer will retransmit to nodes:
// fanout + k, 2*fanout + k, ..., fanout*fanout + k
fn get_retransmit_peers<T>(
    fanout: usize,
    // Predicate fn which identifies this node in the shuffle.
    pred: impl Fn(T) -> bool,
    nodes: impl IntoIterator<Item = T>,
) -> (/*this node's index:*/ usize, impl Iterator<Item = T>) {
    let mut nodes = nodes.into_iter();
    // This node's index within shuffled nodes.
    let Some(index) = nodes.by_ref().position(pred) else {
        // dedup_tvu_addrs might exclude a non-staked node from self.nodes due
        // to duplicate socket/IP addresses.
        return (usize::MAX, Either::Right(std::iter::empty()));
    };
    // Node's index within its neighborhood.
    let offset = index.saturating_sub(1) % fanout;
    // First node in the neighborhood.
    let anchor = index - offset;
    let step = if index == 0 { 1 } else { fanout };
    let peers = (anchor * fanout + offset + 1..)
        .step_by(step)
        .take(fanout)
        .scan(index, move |state, k| -> Option<T> {
            let peer = nodes.by_ref().nth(k - *state - 1)?;
            *state = k;
            Some(peer)
        });
    (index, Either::Left(peers))
}

// Returns the parent node in the turbine broadcast tree.
// Returns None if the node is the root of the tree.
fn get_retransmit_parent<T: Copy>(
    fanout: usize,
    index: usize, // Local node's index within the nodes slice.
    nodes: &[T],
) -> Option<T> {
    // Node's index within its neighborhood.
    let offset = index.saturating_sub(1) % fanout;
    let index = index.checked_sub(1)? / fanout;
    let index = index - index.saturating_sub(1) % fanout;
    let index = if index == 0 { index } else { index + offset };
    nodes.get(index).copied()
}

impl<T> ClusterNodesCache<T> {
    pub fn new(
        // Capacity of underlying LRU-cache in terms of number of epochs.
        cap: usize,
        // A time-to-live eviction policy is enforced to refresh entries in
        // case gossip contact-infos are updated.
        ttl: Duration,
    ) -> Self {
        Self {
            cache: RwLock::new(LruCache::new(cap)),
            ttl,
        }
    }
}

impl<T: 'static> ClusterNodesCache<T> {
    pub(crate) fn get(
        &self,
        shred_slot: Slot,
        root_bank: &Bank,
        working_bank: &Bank,
        cluster_info: &ClusterInfo,
    ) -> Arc<ClusterNodes<T>> {
        // Returns the cached entry for the epoch if it is either uninitialized
        // or not expired yet. Discards the entry if it is already initialized
        // but also expired.
        let get_epoch_entry = |cache: &LruCache<Epoch, _>, epoch, ttl| {
            let entry: &Arc<OnceLock<(Instant, _)>> = cache.get(&epoch)?;
            let Some((asof, _)) = entry.get() else {
                return Some(entry.clone()); // not initialized yet
            };
            (asof.elapsed() < ttl).then(|| entry.clone())
        };
        let epoch_schedule = root_bank.epoch_schedule();
        let epoch = epoch_schedule.get_epoch(shred_slot);
        // Read from the cache with a shared lock.
        let entry = {
            let cache = self.cache.read().unwrap();
            get_epoch_entry(&cache, epoch, self.ttl)
        };
        let use_cha_cha_8 = check_feature_activation_from_bank(
            &feature_set::switch_to_chacha8_turbine::ID,
            shred_slot,
            root_bank,
        );
        // Fall back to exclusive lock if there is a cache miss or the cached
        // entry has already expired.
        let entry: Arc<OnceLock<_>> = entry.unwrap_or_else(|| {
            let mut cache = self.cache.write().unwrap();
            get_epoch_entry(&cache, epoch, self.ttl).unwrap_or_else(|| {
                // Either a cache miss here or the existing entry has already
                // expired. Upsert and return an uninitialized entry.
                let entry = Arc::<OnceLock<_>>::default();
                cache.put(epoch, Arc::clone(&entry));
                entry
            })
        });
        // Initialize if needed by only a single thread outside locks.
        let (_, nodes) = entry.get_or_init(|| {
            let epoch_staked_nodes = [root_bank, working_bank]
                .iter()
                .find_map(|bank| bank.epoch_staked_nodes(epoch))
                .unwrap_or_else(|| {
                    error!(
                        "ClusterNodesCache::get: unknown Bank::epoch_staked_nodes for epoch: \
                         {epoch}, slot: {shred_slot}"
                    );
                    inc_new_counter_error!("cluster_nodes-unknown_epoch_staked_nodes", 1);
                    Arc::<HashMap<Pubkey, /*stake:*/ u64>>::default()
                });
            let nodes = new_cluster_nodes::<T>(
                cluster_info,
                root_bank.cluster_type(),
                &epoch_staked_nodes,
                use_cha_cha_8,
            );
            (Instant::now(), Arc::new(nodes))
        });
        nodes.clone()
    }
}

impl From<ContactInfo> for NodeId {
    #[inline]
    fn from(node: ContactInfo) -> Self {
        NodeId::ContactInfo(node)
    }
}

impl From<Pubkey> for NodeId {
    #[inline]
    fn from(pubkey: Pubkey) -> Self {
        NodeId::Pubkey(pubkey)
    }
}

impl From<&GossipContactInfo> for ContactInfo {
    #[inline]
    fn from(node: &GossipContactInfo) -> Self {
        Self {
            pubkey: *node.pubkey(),
            wallclock: node.wallclock(),
            tvu_udp: node.tvu(Protocol::UDP),
        }
    }
}

#[inline]
pub(crate) fn get_broadcast_protocol(_: &ShredId) -> Protocol {
    Protocol::UDP
}

#[inline]
fn get_root_distance(index: usize, fanout: usize) -> u8 {
    if index == 0 {
        0
    } else if index <= fanout {
        1
    } else if index <= fanout.saturating_add(1).saturating_mul(fanout) {
        2
    } else {
        3 // If changed, update MAX_NUM_TURBINE_HOPS.
    }
}

pub fn make_test_cluster<R: Rng>(
    rng: &mut R,
    num_nodes: usize,
    unstaked_ratio: Option<(u32, u32)>,
) -> (
    Vec<GossipContactInfo>,
    HashMap<Pubkey, u64>, // stakes
    ClusterInfo,
) {
    let (unstaked_numerator, unstaked_denominator) = unstaked_ratio.unwrap_or((1, 7));
    let mut nodes: Vec<_> = repeat_with(|| {
        let pubkey = solana_pubkey::new_rand();
        GossipContactInfo::new_localhost(&pubkey, /*wallclock:*/ timestamp())
    })
    .take(num_nodes)
    .collect();
    nodes.shuffle(rng);
    let keypair = Arc::new(Keypair::new());
    nodes[0] = GossipContactInfo::new_localhost(&keypair.pubkey(), /*wallclock:*/ timestamp());
    let this_node = nodes[0].clone();
    let mut stakes: HashMap<Pubkey, u64> = nodes
        .iter()
        .filter_map(|node| {
            if rng.random_ratio(unstaked_numerator, unstaked_denominator) {
                None // No stake for some of the nodes.
            } else {
                Some((*node.pubkey(), rng.random_range(0..20)))
            }
        })
        .collect();
    // Add some staked nodes with no contact-info.
    stakes.extend(repeat_with(|| (Pubkey::new_unique(), rng.random_range(0..20))).take(100));
    let cluster_info = ClusterInfo::new(this_node, keypair, SocketAddrSpace::Unspecified);
    {
        let now = timestamp();
        let keypair = Keypair::new();
        let mut gossip_crds = cluster_info.gossip.crds.write().unwrap();
        // First node is pushed to crds table by ClusterInfo constructor.
        for node in nodes.iter().skip(1) {
            let node = CrdsData::from(node);
            let node = CrdsValue::new(node, &keypair);
            assert_eq!(
                gossip_crds.insert(node, now, GossipRoute::LocalMessage),
                Ok(())
            );
        }
    }
    (nodes, stakes, cluster_info)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        itertools::Itertools,
        rand::prelude::IndexedRandom as _,
        solana_hash::Hash as SolanaHash,
        solana_ledger::shred::{ProcessShredsStats, ReedSolomonCache, Shredder},
        std::{collections::VecDeque, fmt::Debug, hash::Hash},
        test_case::test_case,
    };

    #[test_case(true /* chacha8 */)]
    #[test_case(false /* chacha20 */)]
    /// Test that we provide a complete coverage
    /// of all the nodes with weighted shuffles
    fn test_complete_cluster_coverage(use_cha_cha_8: bool) {
        let fanout = 10;
        let mut rng = rand::rng();

        let (_nodes, stakes, cluster_info) = make_test_cluster(&mut rng, 20, Some((0, 1)));
        let slot_leader = cluster_info.id();

        // create a test cluster
        let cluster_nodes = new_cluster_nodes::<BroadcastStage>(
            &cluster_info,
            ClusterType::Development,
            &stakes,
            use_cha_cha_8,
        );

        let shred = Shredder::new(2, 1, 0, 0)
            .unwrap()
            .entries_to_merkle_shreds_for_tests(
                &Keypair::new(),
                &[],
                true,
                SolanaHash::default(),
                0,
                0,
                &ReedSolomonCache::default(),
                &mut ProcessShredsStats::default(),
            )
            .0
            .pop()
            .unwrap();

        let mut weighted_shuffle = cluster_nodes.weighted_shuffle.clone();
        let mut chacha_rng = TurbineRng::new_seeded(&slot_leader, &shred.id(), use_cha_cha_8);

        let shuffled_nodes: Vec<&Node> = weighted_shuffle
            .shuffle(&mut chacha_rng)
            .map(|i| &cluster_nodes.nodes[i])
            .collect();

        // Slot leader obviously has the shred
        let mut covered: HashSet<Pubkey> = HashSet::from([slot_leader]);
        // The root node has the shred sent to it initially
        let mut queue = VecDeque::from([*shuffled_nodes[0].pubkey()]);

        // traverse the turbine tree using the queue of nodes to visit (BFS)
        while let Some(addr) = queue.pop_front() {
            if !covered.insert(addr) {
                panic!("Should not send to already covered nodes, instead sending to {addr}");
            }
            let (_, peers) = get_retransmit_peers(
                fanout,
                |n: &Node| n.pubkey() == &addr,
                shuffled_nodes.clone(),
            );

            // visit all child nodes
            for peer in peers {
                trace!("{} is child of {addr}", peer.pubkey());
                queue.push_back(*peer.pubkey());
                if stakes[peer.pubkey()] == 0 {
                    continue; // no check of retransmit parents for unstaked nodes
                }
                // luckily for us, ClusterNodes<RetransmitStage> does not do anything with own identity
                let mut peer_cluster_nodes = new_cluster_nodes::<RetransmitStage>(
                    &cluster_info,
                    ClusterType::Development,
                    &stakes,
                    use_cha_cha_8,
                );
                peer_cluster_nodes.pubkey = *peer.pubkey();
                // check that the parent computed by the child matches actual parent.
                let parent = peer_cluster_nodes
                    .get_retransmit_parent(&slot_leader, &shred.id(), fanout)
                    .unwrap();

                assert_eq!(
                    Some(addr),
                    parent,
                    "Found incorrect parent for node {}",
                    peer_cluster_nodes.pubkey
                );
            }
        }

        // Convert cluster_nodes into hashset of pubkeys
        let all_nodes: HashSet<_> = cluster_nodes.nodes.iter().map(|n| *n.pubkey()).collect();
        assert_eq!(all_nodes, covered, "All nodes must be covered");
    }

    #[test]
    fn test_cluster_nodes_retransmit() {
        let mut rng = rand::rng();
        let (nodes, stakes, cluster_info) = make_test_cluster(&mut rng, 1_000, None);
        // ClusterInfo::tvu_peers excludes the node itself.
        assert_eq!(
            cluster_info.tvu_peers(GossipContactInfo::clone).len(),
            nodes.len() - 1
        );
        let cluster_nodes = new_cluster_nodes::<RetransmitStage>(
            &cluster_info,
            ClusterType::Development,
            &stakes,
            false,
        );
        // All nodes with contact-info should be in the index.
        // Staked nodes with no contact-info should be included.
        assert!(cluster_nodes.nodes.len() > nodes.len());
        // Assert that all nodes keep their contact-info.
        // and, all staked nodes are also included.
        {
            let cluster_nodes: HashMap<_, _> = cluster_nodes
                .nodes
                .iter()
                .map(|node| (node.pubkey(), node))
                .collect();
            for node in &nodes {
                assert_eq!(
                    cluster_nodes[node.pubkey()]
                        .contact_info()
                        .unwrap()
                        .pubkey(),
                    node.pubkey()
                );
            }
            for (pubkey, stake) in &stakes {
                if *stake > 0 {
                    assert_eq!(cluster_nodes[pubkey].stake, *stake);
                }
            }
        }
    }

    #[test_case(true)/*ChaCha8 */]
    #[test_case(false)/*ChaCha20 */]
    fn test_cluster_nodes_broadcast(use_cha_cha_8: bool) {
        let mut rng = rand::rng();
        let (nodes, stakes, cluster_info) = make_test_cluster(&mut rng, 1_000, None);
        // ClusterInfo::tvu_peers excludes the node itself.
        assert_eq!(
            cluster_info.tvu_peers(GossipContactInfo::clone).len(),
            nodes.len() - 1
        );
        let cluster_nodes = ClusterNodes::<BroadcastStage>::new(
            &cluster_info,
            ClusterType::Development,
            &stakes,
            use_cha_cha_8,
        );
        // All nodes with contact-info should be in the index.
        // Excluding this node itself.
        // Staked nodes with no contact-info should be included.
        assert!(cluster_nodes.nodes.len() > nodes.len());
        // Assert that all nodes keep their contact-info.
        // and, all staked nodes are also included.
        {
            let cluster_nodes: HashMap<_, _> = cluster_nodes
                .nodes
                .iter()
                .map(|node| (node.pubkey(), node))
                .collect();
            for node in &nodes {
                assert_eq!(
                    cluster_nodes[node.pubkey()]
                        .contact_info()
                        .unwrap()
                        .pubkey(),
                    node.pubkey()
                );
            }
            for (pubkey, stake) in &stakes {
                if *stake > 0 {
                    assert_eq!(cluster_nodes[pubkey].stake, *stake);
                }
            }
        }
    }

    // A cluster of nodes that all know each other, each with its own
    // address for shreds: every node's keypair and gossip entry.
    fn rotor_test_cluster(stakes: &[u64]) -> (Vec<Arc<Keypair>>, Vec<GossipContactInfo>) {
        let keypairs: Vec<_> = repeat_with(|| Arc::new(Keypair::new()))
            .take(stakes.len())
            .collect();
        let nodes = keypairs
            .iter()
            .enumerate()
            .map(|(k, keypair)| {
                let mut node = GossipContactInfo::new_localhost(&keypair.pubkey(), timestamp());
                let addr = SocketAddr::from(([10, 1, (k / 250) as u8, (k % 250) as u8 + 1], 8001));
                node.set_tvu(Protocol::UDP, addr).unwrap();
                node
            })
            .collect();
        (keypairs, nodes)
    }

    fn rotor_cluster_info(keypair: &Arc<Keypair>, nodes: &[GossipContactInfo]) -> ClusterInfo {
        let pubkey = keypair.pubkey();
        let this_node = nodes.iter().find(|node| node.pubkey() == &pubkey).unwrap();
        let cluster_info = ClusterInfo::new(
            this_node.clone(),
            keypair.clone(),
            SocketAddrSpace::Unspecified,
        );
        {
            let signer = Keypair::new();
            let mut gossip_crds = cluster_info.gossip.crds.write().unwrap();
            for node in nodes.iter().filter(|node| node.pubkey() != &pubkey) {
                let node = CrdsValue::new(CrdsData::from(node), &signer);
                gossip_crds
                    .insert(node, timestamp(), GossipRoute::LocalMessage)
                    .unwrap();
            }
        }
        cluster_info
    }

    // White paper 2.2: the leader sends each shred to its relay, and the
    // relay sends it to all nodes except the leader and itself, the next
    // leader first and then by decreasing stake.
    #[test]
    fn test_rotor_relay_sends_to_everyone() {
        const LEADER: usize = 0;
        const NODE: usize = 1;
        const NEXT_LEADER: usize = 7;
        // 300 nodes, far more than the 200 children of a node in Agave's
        // tree. The last 40 have no stake, like RPC nodes.
        let mut stake_of: Vec<u64> = (0..300u64).map(|k| 1_000 + 37 * (k % 11)).collect();
        stake_of[LEADER] = 30_000;
        stake_of[NODE] = 60_000;
        stake_of[260..].fill(0);
        let (keypairs, nodes) = rotor_test_cluster(&stake_of);
        let pubkeys: Vec<Pubkey> = keypairs.iter().map(|keypair| keypair.pubkey()).collect();
        let mut stakes: HashMap<Pubkey, u64> = pubkeys
            .iter()
            .copied()
            .zip(stake_of.iter().copied())
            .filter(|(_, stake)| *stake > 0)
            .collect();
        // A staked validator that is not in gossip.
        let absent = Pubkey::new_unique();
        stakes.insert(absent, 20_000);
        let stake = |pubkey: &Pubkey| stakes.get(pubkey).copied().unwrap_or_default();
        let (leader, node, next_leader) = (pubkeys[LEADER], pubkeys[NODE], pubkeys[NEXT_LEADER]);
        let space = SocketAddrSpace::Unspecified;
        let rotor = Dissemination::Rotor {
            next_leader: Some(next_leader),
        };

        let leader_view = ClusterNodes::<BroadcastStage>::new(
            &rotor_cluster_info(&keypairs[LEADER], &nodes),
            ClusterType::Development,
            &stakes,
            false,
        );
        let view = |k: usize| {
            new_cluster_nodes::<RetransmitStage>(
                &rotor_cluster_info(&keypairs[k], &nodes),
                ClusterType::Development,
                &stakes,
                false,
            )
        };
        let (node_view, other_view, unstaked_view) = (view(NODE), view(42), view(299));
        let in_gossip = nodes.len();

        let (mut as_relay, mut leader_as_relay, mut absent_relay) = (0, 0, 0);
        let mut relays_of_slice = Vec::new();
        for (slot, index, shred_type) in itertools::iproduct!(
            [5u64, 6],
            0..192u32,
            [ShredType::Data, ShredType::Code]
        ) {
            let shred = ShredId::new(slot, index, shred_type);
            // Every node, staked or not, names the same relay.
            let relay = leader_view.rotor_relay(&leader, &shred).unwrap();
            for view in [&node_view, &other_view, &unstaked_view] {
                assert_eq!(view.rotor_relay(&leader, &shred), Some(relay));
            }
            assert!(stake(&relay) > 0);
            if slot == 5 && index < 32 {
                relays_of_slice.push(relay);
            }

            // The leader sends to the relay alone, unless it is the relay.
            let peers = leader_view
                .get_rotor_broadcast_peers(&shred, Some(&next_leader), &space)
                .unwrap();
            if relay == leader {
                leader_as_relay += 1;
                assert_eq!(peers.len(), in_gossip - 1);
                assert_eq!(peers[0].0, next_leader);
            } else if relay == absent {
                absent_relay += 1;
                assert!(peers.is_empty());
            } else {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].0, relay);
                assert_eq!(leader_view.node_at_tvu_addr(&peers[0].1), Some(relay));
            }

            // Only the relay passes the shred on, to everyone at once.
            let (distance, addrs) = node_view
                .get_dissemination_addrs(&leader, &shred, &rotor, &space)
                .unwrap();
            let (_, other_addrs) = other_view
                .get_dissemination_addrs(&leader, &shred, &rotor, &space)
                .unwrap();
            assert_eq!(other_addrs.is_empty(), relay != pubkeys[42]);
            if relay != node {
                assert_eq!((distance, addrs.len()), (1, 0));
                continue;
            }
            as_relay += 1;
            assert_eq!(distance, 0);
            let receivers: Vec<Pubkey> = addrs
                .iter()
                .map(|addr| node_view.node_at_tvu_addr(addr).unwrap())
                .collect();
            // All nodes but the leader and the relay, each once.
            assert_eq!(receivers.len(), in_gossip - 2);
            assert_eq!(receivers.iter().collect::<HashSet<_>>().len(), in_gossip - 2);
            assert!(!receivers.contains(&leader) && !receivers.contains(&node));
            // The next leader first, the others by decreasing stake, so
            // nodes without stake come last.
            assert_eq!(receivers[0], next_leader);
            assert!(receivers[1..].windows(2).all(|pair| stake(&pair[0]) >= stake(&pair[1])));
            assert_eq!(stake(&receivers[1]), 1_000 + 37 * 10);
            assert_eq!(stake(receivers.last().unwrap()), 0);
        }
        // With about 14% and 7% of the stake both are relays for some shreds.
        assert!(as_relay > 60 && leader_as_relay > 20 && absent_relay > 10);
        // One slice has 64 shreds and 64 relay positions: partition sampling
        // gives a node its share of them rounded down, or one more.
        assert_eq!(relays_of_slice.len(), relays::RELAYS);
        let held = relays_of_slice.iter().filter(|relay| **relay == node).count();
        let certain = (stake(&node) * relays::RELAYS as u64 / stakes.values().sum::<u64>()) as usize;
        assert!(certain >= 9 && (certain..=certain + 1).contains(&held), "{held}");

        // The leader does not pass on its own shreds.
        let shred = ShredId::new(5, 0, ShredType::Data);
        let leader_view = view(LEADER);
        assert!(matches!(
            leader_view.get_dissemination_addrs(&leader, &shred, &rotor, &space),
            Err(Error::Loopback { .. })
        ));
        // Without Alpenglow nothing changes: Agave's tree, at most 200 children.
        let turbine = node_view
            .get_dissemination_addrs(&leader, &shred, &Dissemination::Turbine, &space)
            .unwrap();
        let tree = node_view
            .get_retransmit_addrs(&leader, &shred, DATA_PLANE_FANOUT, &space)
            .unwrap();
        assert_eq!(turbine, tree);
        assert!(turbine.1.len() <= DATA_PLANE_FANOUT);
        // Without a next leader, or when the relay is the next leader, the
        // order is by stake alone.
        let by_stake = node_view
            .rotor_recipients(&leader, None, &space)
            .map(|(pubkey, _)| stake(&pubkey))
            .collect::<Vec<_>>();
        assert_eq!(by_stake.len(), in_gossip - 2);
        assert!(by_stake.windows(2).all(|pair| pair[0] >= pair[1]));
        assert_eq!(
            node_view.rotor_recipients(&leader, Some(&node), &space).count(),
            in_gossip - 2
        );
    }

    // Checks (1) computed retransmit children against expected children and
    // (2) computed parent of each child against the expected parent.
    fn check_retransmit_nodes<T>(fanout: usize, nodes: &[T], peers: Vec<Vec<T>>)
    where
        T: Copy + Eq + PartialEq + Debug + Hash,
    {
        // Map node identities to their index within the shuffled tree.
        let cache: HashMap<_, _> = nodes
            .iter()
            .copied()
            .enumerate()
            .map(|(k, node)| (node, k))
            .collect();
        let offset = peers.len();
        // Root node's parent is None.
        assert_eq!(get_retransmit_parent(fanout, /*index:*/ 0, nodes), None);
        for (k, peers) in peers.into_iter().enumerate() {
            {
                let (index, retransmit_peers) =
                    get_retransmit_peers(fanout, |node| node == &nodes[k], nodes);
                assert_eq!(peers, retransmit_peers.copied().collect::<Vec<_>>());
                assert_eq!(index, k);
            }
            let parent = Some(nodes[k]);
            for peer in peers {
                assert_eq!(get_retransmit_parent(fanout, cache[&peer], nodes), parent);
            }
        }
        // Remaining nodes have no children.
        for k in offset..nodes.len() {
            let (index, mut peers) = get_retransmit_peers(fanout, |node| node == &nodes[k], nodes);
            assert_eq!(peers.next(), None);
            assert_eq!(index, k);
        }
    }

    #[test]
    fn test_get_retransmit_nodes() {
        // fanout 2
        let nodes = [
            7, // root
            6, 10, // 1st layer
            // 2nd layer
            5, 19, // 1st neighborhood
            0, 14, // 2nd
            // 3rd layer
            3, 1, // 1st neighborhood
            12, 2, // 2nd
            11, 4, // 3rd
            15, 18, // 4th
            // 4th layer
            13, 16, // 1st neighborhood
            17, 9, // 2nd
            8, // 3rd
        ];
        let peers = vec![
            vec![6, 10],
            vec![5, 0],
            vec![19, 14],
            vec![3, 12],
            vec![1, 2],
            vec![11, 15],
            vec![4, 18],
            vec![13, 17],
            vec![16, 9],
            vec![8],
        ];
        check_retransmit_nodes(/*fanout:*/ 2, &nodes, peers);
        // fanout 3
        let nodes = [
            19, // root
            14, 15, 28, // 1st layer
            // 2nd layer
            29, 4, 5, // 1st neighborhood
            9, 16, 7, // 2nd
            26, 23, 2, // 3rd
            // 3rd layer
            31, 3, 17, // 1st neighborhood
            20, 25, 0, // 2nd
            13, 30, 18, // 3rd
            35, 21, 22, // 4th
            6, 8, 11, // 5th
            27, 1, 10, // 6th
            12, 24, 34, // 7th
            33, 32, // 8th
        ];
        let peers = vec![
            vec![14, 15, 28],
            vec![29, 9, 26],
            vec![4, 16, 23],
            vec![5, 7, 2],
            vec![31, 20, 13],
            vec![3, 25, 30],
            vec![17, 0, 18],
            vec![35, 6, 27],
            vec![21, 8, 1],
            vec![22, 11, 10],
            vec![12, 33],
            vec![24, 32],
            vec![34],
        ];
        check_retransmit_nodes(/*fanout:*/ 3, &nodes, peers);
        let nodes = [
            5, // root
            34, 52, 8, // 1st layer
            // 2nd layar
            44, 18, 2, // 1st neighborhood
            42, 47, 46, // 2nd
            11, 26, 28, // 3rd
            // 3rd layer
            53, 23, 37, // 1st neighborhood
            40, 13, 7, // 2nd
            50, 35, 22, // 3rd
            3, 27, 31, // 4th
            10, 48, 15, // 5th
            19, 6, 30, // 6th
            36, 45, 1, // 7th
            38, 12, 17, // 8th
            4, 32, 16, // 9th
            // 4th layer
            41, 49, 24, // 1st neighborhood
            14, 9, 0, // 2nd
            29, 21, 39, // 3rd
            43, 51, 33, // 4th
            25, 20, // 5th
        ];
        let peers = vec![
            vec![34, 52, 8],
            vec![44, 42, 11],
            vec![18, 47, 26],
            vec![2, 46, 28],
            vec![53, 40, 50],
            vec![23, 13, 35],
            vec![37, 7, 22],
            vec![3, 10, 19],
            vec![27, 48, 6],
            vec![31, 15, 30],
            vec![36, 38, 4],
            vec![45, 12, 32],
            vec![1, 17, 16],
            vec![41, 14, 29],
            vec![49, 9, 21],
            vec![24, 0, 39],
            vec![43, 25],
            vec![51, 20],
            vec![33],
        ];
        check_retransmit_nodes(/*fanout:*/ 3, &nodes, peers);
    }

    #[test_case(2, 1_347)]
    #[test_case(3, 1_359)]
    #[test_case(4, 4_296)]
    #[test_case(5, 3_925)]
    #[test_case(6, 8_778)]
    #[test_case(7, 9_879)]
    fn test_get_retransmit_nodes_round_trip(fanout: usize, size: usize) {
        let mut rng = rand::rng();
        let mut nodes: Vec<_> = (0..size).collect();
        nodes.shuffle(&mut rng);
        // Map node identities to their index within the shuffled tree.
        let cache: HashMap<_, _> = nodes
            .iter()
            .copied()
            .enumerate()
            .map(|(k, node)| (node, k))
            .collect();
        // Root node's parent is None.
        assert_eq!(get_retransmit_parent(fanout, /*index:*/ 0, &nodes), None);
        for k in 1..size {
            let parent = get_retransmit_parent(fanout, k, &nodes).unwrap();
            let (index, mut peers) = get_retransmit_peers(fanout, |node| node == &parent, &nodes);
            assert_eq!(index, cache[&parent]);
            assert_eq!(peers.find(|&&peer| peer == nodes[k]), Some(&nodes[k]));
        }
        for k in 0..size {
            let parent = Some(nodes[k]);
            let (index, peers) = get_retransmit_peers(fanout, |node| node == &nodes[k], &nodes);
            assert_eq!(index, k);
            for peer in peers {
                assert_eq!(get_retransmit_parent(fanout, cache[peer], &nodes), parent);
            }
        }
    }

    #[test]
    fn test_sort_and_dedup_nodes() {
        let mut rng = rand::rng();
        let pubkeys: Vec<Pubkey> =
            std::iter::repeat_with(|| Pubkey::from(rng.random::<[u8; 32]>()))
                .take(50)
                .collect();
        let stakes = std::iter::repeat_with(|| rng.random_range(0..100u64));
        let stakes: HashMap<Pubkey, u64> = pubkeys.iter().copied().zip(stakes).collect();
        let mut nodes: Vec<Node> = std::iter::repeat_with(|| {
            let pubkey = pubkeys.choose(&mut rng).copied().unwrap();
            let stake = stakes[&pubkey];
            let node = GossipContactInfo::new_localhost(&pubkey, /*wallclock:*/ timestamp());
            [
                Node {
                    node: NodeId::from(ContactInfo::from(&node)),
                    stake,
                },
                Node {
                    node: NodeId::from(pubkey),
                    stake,
                },
            ]
        })
        .flatten()
        .take(10_000)
        .collect();
        let mut unique_pubkeys: HashSet<Pubkey> = nodes.iter().map(Node::pubkey).copied().collect();
        nodes.shuffle(&mut rng);
        sort_and_dedup_nodes(&mut nodes);
        // Assert that stakes are non-decreasing.
        for (a, b) in nodes.iter().tuple_windows() {
            assert!(a.stake >= b.stake);
        }
        // Assert that larger pubkey tie-breaks equal stakes.
        for (a, b) in nodes.iter().tuple_windows() {
            if a.stake == b.stake {
                assert!(a.pubkey() > b.pubkey());
            }
        }
        // Assert that NodeId::Pubkey are dropped in favor of
        // NodeId::ContactInfo.
        for node in &nodes {
            assert_matches!(node.node, NodeId::ContactInfo(_));
        }
        // Assert that unique pubkeys are preserved.
        for node in &nodes {
            assert!(unique_pubkeys.remove(node.pubkey()))
        }
        assert!(unique_pubkeys.is_empty());
    }
}
