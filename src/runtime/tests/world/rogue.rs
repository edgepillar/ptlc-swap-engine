//! A party that runs no engine of ours, and tries what it can against one
//! that does.
//!
//! It sees every block and message as soon as a node has it, pays any price,
//! and keeps to no deadline. It funds what was not agreed, says what is not
//! so, unlocks in the last second, takes back what it paid with, and pays its
//! peer with coins that nobody asked for. It may make some of the momentums and
//! blocks, and write the terms (`offer`). What it does follows from the seed.
//! The other party runs the engine, and has all the troubles of the world
//! besides. However the swap ends, that party must not have paid for nothing.

use ::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    consensus::{deserialize, serialize},
};
use ptlc_crypto_core::{AdaptorPoint, CompletionSecret, PreSignature, VerificationKey};

use super::{
    super::fake_node::damaged::{Damage, nonsense},
    contract::{Call, Key, Lock, reclaim_message},
    v1a::{Outcome, number, sweep},
    *,
};
use crate::{
    nom::{QSR, ZNN},
    session::{
        LegEnd, LegId,
        agreement::{Agreement, BitcoinAgreement},
        message::{AbortReason, Body},
        v1a as nom_pair, v1b as bitcoin_pair,
    },
};

/// How an entry differs from the agreed one.
#[derive(Clone, Copy, Debug)]
enum BadEntry {
    Amount(i64),
    Token,
    Expiry(i64),
    PointType,
    Lock,
    Destination,
    /// Whoever has a witness gets it, if the contract allows that.
    Anyone,
}

/// How a message about a funded leg differs from what it should say.
#[derive(Clone, Copy, Debug)]
enum BadWord {
    /// Another entry, or another output of the funding.
    Entry,
    /// A pre-signature with one bit changed, or for another entry, or
    /// everything for another funding of the same output.
    Signature,
    Elsewhere,
    /// Another funding, or another claim.
    Funding,
    Claim,
}

/// How a funding on Bitcoin differs from the agreed one.
#[derive(Clone, Copy, Debug)]
enum BadFunding {
    Amount(i64),
    Script,
    /// One that no block takes.
    Unpaid,
    /// A coin that was spent otherwise before.
    Spent,
}

/// What the rogue's child pays, which is far more than any block asks.
const HEAVY_SAT: u64 = 90_000;

/// What a claim pays with its child, if not far more than any block asks.
#[derive(Clone, Copy, Debug)]
enum BadFee {
    /// The agreed fee, and no child.
    Agreed,
    /// Much, for a child so large that it is little for each byte.
    Heavy,
}

/// What the rogue does other than agreed. The rest is in its times.
#[derive(Debug)]
struct Ways {
    entry: Option<BadEntry>,
    word: Option<BadWord>,
    funding: Option<BadFunding>,
    /// It says it both ways: wrong first, or right first.
    both: Option<bool>,
    /// It funds twice.
    twice: bool,
    /// It spends the coin of its funding again, so many seconds later, or as soon
    /// as a branch that lost has taken the funding with it.
    takes_back: Option<i64>,
    pounces: bool,
    /// What it spends the coin for then is the same output once more.
    again: bool,
    /// It gives up out loud, so many seconds after the beginning.
    aborts: Option<i64>,
    /// Someone else sends its Unlock.
    by_proxy: bool,
    /// It gives the pillars two blocks for one place in its chain.
    contradicts: bool,
    /// It sends what makes no sense, or is not from it.
    babbles: bool,
    /// Someone else sends a copy of the peer's Unlock.
    copies: bool,
    /// As v1b's Alice, she fills Bob's list with Unlocks that never get in, and
    /// has another one take his entry before it is deep.
    decoys: bool,
    /// So many payouts that nobody asked for.
    gifts: usize,
    /// It unlocks and claims nothing, and takes nothing back.
    leaves: bool,
    /// It is the first pillar, and leaves out what the peer sends.
    pillar: bool,
    /// Only that pillar gets its Unlock, so nobody sees it before a momentum has
    /// it.
    hides: bool,
    /// One block in so many is its own, and leaves out what the peer sends.
    mines: Option<u64>,
    /// So many seconds after the beginning, every block begins to say that it is
    /// two hours later.
    ahead: Option<i64>,
    /// As v1b's Bob, it claims for a price that keeps the claim waiting.
    cheap: Option<BadFee>,
    /// It has written the terms, and unlocks when they leave its peer the least
    /// time.
    wrote: bool,
    /// Its pillar takes blocks that the peer has replaced, builds beside
    /// momentums that have one, or makes none.
    hoards: bool,
    forks: bool,
    idles: bool,
    /// One block of its own in so many takes the place of one that has something
    /// of the peer.
    undoes: Option<u64>,
    /// As v1b's Alice, she sends an Unlock that gets in before Bob's Create.
    early: bool,
    /// Its entry has a reclaim lock, which the peer's node does not tell of. It
    /// takes the entry back with a signature.
    signs: bool,
}

/// The key of its reclaim lock.
const RECLAIMS: Key = Key {
    kind: 0,
    secret: [0x33; 32],
};

pub(super) struct Rogue {
    pub(super) role: Role,
    keys: Keystore,
    secret: CompletionSecret,
    scalar: [u8; 32],
    ways: Ways,
    rng: Rng,
    sequence: u64,
    /// When each step is due, in seconds, once it was asked for.
    due: BTreeMap<&'static str, i64>,
    /// When each message went out last, and how often it did.
    said: BTreeMap<&'static str, (i64, u32)>,
    /// What the peer has said of the leg that it funds.
    heard: Vec<Body>,
    /// What it has said itself.
    words: Vec<Body>,
    /// Draws what it says with something else in it, if it does that: its own
    /// words and those of its peer, all well signed.
    garbles: Option<Rng>,
    /// Its own entries.
    entries: Vec<Hash>,
    /// Its funding on Bitcoin.
    funding: Option<Transaction>,
    was_mined: bool,
    took_back: bool,
    /// Its claim or refund, once it was signed.
    spend: Option<Transaction>,
    given: usize,
    copied: bool,
    decoyed: bool,
    was_early: bool,
}

fn maybe<T>(rng: &mut Rng, one_in: u64, some: impl FnOnce(&mut Rng) -> T) -> Option<T> {
    rng.one_in(one_in).then(|| some(rng))
}

impl Ways {
    fn new(rng: &mut Rng, wrote: bool) -> Self {
        Self {
            entry: maybe(rng, 5, |rng| match rng.range(0, 6) {
                0 => BadEntry::Amount([-1, 1][rng.range(0, 1) as usize]),
                1 => BadEntry::Token,
                2 => BadEntry::Expiry([-600, -300, -1, 1, 600][rng.range(0, 4) as usize]),
                3 => BadEntry::PointType,
                4 => BadEntry::Lock,
                5 => BadEntry::Destination,
                _ => BadEntry::Anyone,
            }),
            word: maybe(rng, 5, |rng| match rng.range(0, 4) {
                0 => BadWord::Entry,
                1 => BadWord::Signature,
                2 => BadWord::Elsewhere,
                3 => BadWord::Funding,
                _ => BadWord::Claim,
            }),
            funding: maybe(rng, 6, |rng| match rng.range(0, 3) {
                0 => BadFunding::Amount([-1, 1][rng.range(0, 1) as usize]),
                1 => BadFunding::Script,
                2 => BadFunding::Unpaid,
                _ => BadFunding::Spent,
            }),
            both: maybe(rng, 6, |rng| rng.one_in(2)),
            twice: rng.one_in(12),
            takes_back: maybe(rng, 5, |rng| rng.range(0, 3_600)),
            pounces: rng.one_in(3),
            aborts: maybe(rng, 10, |rng| rng.range(0, 3_600)),
            by_proxy: rng.one_in(3),
            contradicts: rng.one_in(5),
            babbles: rng.one_in(6),
            copies: rng.one_in(5),
            decoys: rng.one_in(6),
            gifts: maybe(rng, 6, |rng| rng.range(1, 4) as usize).unwrap_or(0),
            leaves: rng.one_in(12),
            again: rng.one_in(2),
            pillar: rng.one_in(3),
            hides: rng.one_in(2),
            mines: maybe(rng, 3, |rng| rng.range(3, 6) as u64),
            ahead: match wrote {
                true => Some(rng.range(0, 3_600)),
                false => maybe(rng, 3, |rng| rng.range(0, 24 * 3_600)),
            },
            wrote,
            cheap: maybe(rng, 4, |rng| match rng.one_in(2) {
                true => BadFee::Agreed,
                false => BadFee::Heavy,
            }),
            hoards: rng.one_in(2),
            forks: rng.one_in(3),
            idles: rng.one_in(8),
            undoes: maybe(rng, 3, |rng| rng.range(2, 6) as u64),
            early: rng.one_in(4),
            signs: rng.one_in(3),
        }
    }

    /// Whether it keeps to the agreement in what it funds and says.
    fn is_honest(&self) -> bool {
        self.entry.is_none() && self.word.is_none() && self.both.is_none()
    }
}

impl Rogue {
    /// `wrote` says that the terms are its own.
    pub(super) fn new(world: &mut World, role: Role, seed: u64, wrote: bool) -> Self {
        let mut rng = Rng::new(seed ^ 0x0bad);
        let mut odd = Rng::new(seed ^ 0x0ddd);
        let garbles = odd.one_in(4).then_some(odd);
        let keys = Keystore::open(&world.party(role).folder).unwrap();
        let alice = Keystore::open(&world.party(Role::Alice).folder).unwrap();
        world.nom.fused.insert(keys.account().address(), 10_000_000);
        let ways = Ways::new(&mut rng, wrote);
        let odd = garbles.as_ref().map_or("", |_| ", and garbles");
        world.tell(|| format!("{role:?} is a rogue: {ways:?}{odd}"));
        let clocks = world.plan.ahead;
        let (terms, near) = (world.plan.terms.clone(), world.plan.near);
        world.tell(|| match &terms {
            Terms::V1a(agreement) => format!(
                "{} confirmations, {:?}, {} s to answer; clocks {clocks:?} s ahead, near {near:?}",
                agreement.confirmations,
                agreement.timing,
                agreement.long.expiry - agreement.short.expiry
            ),
            Terms::V1b(agreement) => format!(
                "{} confirmations, {:?}; clocks {clocks:?} s ahead, near {near:?}",
                agreement.confirmations, agreement.timing
            ),
        });
        if ways.pillar {
            world.nom.shuns = Some(world.party(role.peer()).account);
            world.nom.hoards = ways.hoards;
            world.nom.forks = ways.forks && world.plan.pillars > 2;
            world.nom.idles = ways.idles && world.plan.pillars > 2;
            // No party can swap through a pillar of the peer alone.
            if world.pillars_near(role.peer()) == [0] {
                world.plan.near[role.peer() as usize] = 2;
                world.link();
            }
        }
        if let (Terms::V1b(agreement), Some(bitcoin)) = (&world.plan.terms, &mut world.bitcoin) {
            let leg = &agreement.bitcoin;
            let funding = v1b::funding(agreement).output[0].script_pubkey.clone();
            let peers = match role.peer() {
                Role::Alice => vec![p2tr(&leg.alice_output_key), funding],
                Role::Bob => vec![p2tr(&leg.bob_output_key)],
            };
            bitcoin.shuns = ways.mines.map(|one_in| (one_in, peers));
            if leg.confirmations > 1 {
                bitcoin.undoes = ways.undoes.unwrap_or(NEVER);
            }
            bitcoin.odd_times = ways.undoes.is_none() && ways.mines.is_some();
            bitcoin.ahead_from = ways.ahead.map_or(i64::MAX, |after| START + after);
        }
        Self {
            role,
            secret: alice.adaptor_secret().unwrap(),
            scalar: *alice.adaptor_scalar().unwrap(),
            keys,
            ways,
            rng,
            sequence: 0,
            due: BTreeMap::new(),
            said: BTreeMap::new(),
            heard: Vec::new(),
            words: Vec::new(),
            garbles,
            entries: Vec::new(),
            funding: None,
            was_mined: false,
            took_back: false,
            spend: None,
            given: 0,
            copied: false,
            decoyed: false,
            was_early: false,
        }
    }

    /// Whether `step` is due now. It becomes so at a time that is drawn when it
    /// is asked for first: mostly soon, often right before `until`, and
    /// sometimes after it. With an entry that expires too early, waiting pays.
    fn is_due(&mut self, step: &'static str, now: i64, until: i64) -> bool {
        let rng = &mut self.rng;
        let waits = matches!(self.ways.entry, Some(BadEntry::Expiry(..0)));
        let at = *self.due.entry(step).or_insert_with(|| {
            let left = (until - now).max(0);
            // Alice may have to try her way into the chain before she unlocks.
            match step {
                // She still has to have the time for that after the entry has expired.
                "tell" if waits => return until + rng.range(-600, -60),
                "unlock" if waits => return until + rng.range(-60, -5),
                "unlock" if self.ways.wrote && !rng.one_in(3) => {
                    return until + rng.range(-25, -1);
                }
                _ => {}
            }
            match rng.range(0, 9) {
                0..=4 => now + rng.range(0, 30),
                5..=6 => now + rng.range(0, left),
                7..=8 => until + rng.range(-40, 5),
                _ => until + rng.range(0, 900),
            }
        });
        now >= at
    }

    fn say(&mut self, world: &mut World, mut body: Body) {
        self.sequence += 1;
        if !self.words.contains(&body) {
            self.words.push(body.clone());
            // The peer goes by the first word on its leg, and looks at no other.
            if let Some(rng) = &mut self.garbles
                && rng.one_in(3)
            {
                body = nonsense(&body, rng);
            }
        }
        let terms = &world.plan.terms;
        let identity = self.keys.identity();
        let envelope = Envelope::seal(identity, terms, self.role, self.sequence, body).unwrap();
        self.post(world, envelope);
    }

    /// Say something that no engine would say now.
    fn babble(&mut self, world: &mut World) {
        if !self.ways.babbles || !self.rng.one_in(8) {
            return;
        }
        let entry_id = [0x5c; 32];
        let pre_signature = [0x02; 65];
        let body = match self.rng.range(0, 5) {
            0 => Body::NomFunded { entry_id },
            1 => Body::LongFunded {
                entry_id,
                pre_signature,
            },
            2 => Body::ShortFunded {
                entry_id,
                pre_signature,
            },
            3 => Body::BtcFunded {
                funding: vec![0x01; 80],
                vout: 7,
                template: Vec::new(),
                pre_signature,
            },
            _ => Body::Accept {},
        };
        // What the peer awaits is said elsewhere, right or wrong.
        let is_awaited = matches!(
            (&world.plan.terms, self.role, &body),
            (Terms::V1a(_), Role::Alice, Body::LongFunded { .. })
                | (Terms::V1a(_), Role::Bob, Body::ShortFunded { .. })
                | (Terms::V1b(_), Role::Alice, Body::BtcFunded { .. })
                | (Terms::V1b(_), Role::Bob, Body::NomFunded { .. })
        );
        let terms = &world.plan.terms;
        let number = u64::MAX - self.rng.next() % 9;
        let identity = self.keys.identity();
        let mut envelope = Envelope::seal(identity, terms, self.role, number, body).unwrap();
        // One that is not from this party, or for this swap, is no word of it.
        match self.rng.range(0, 4) {
            0 => envelope.signature[7] ^= 1,
            1 => envelope.session[0] ^= 1,
            2 => envelope.sender = terms.party(self.role.peer()).identity,
            3 => envelope.version += 1,
            _ if is_awaited => return,
            _ => {}
        }
        self.post(world, envelope);
    }

    /// Say again what one of the two has said, with something else in it. Now
    /// and then the message is damaged after it was signed.
    fn garble(&mut self, world: &mut World) {
        let Some(rng) = &mut self.garbles else {
            return;
        };
        let bodies: Vec<_> = self.words.iter().chain(&self.heard).collect();
        if bodies.is_empty() || !rng.one_in(6) {
            return;
        }
        let body = bodies[(rng.next() % bodies.len() as u64) as usize];
        // Only Alice can seal the Offer, and giving up is one of its ways.
        if matches!(body, Body::Offer { .. } | Body::Abort { .. }) {
            return;
        }
        let (body, number) = (nonsense(body, rng), u64::MAX / 2 + rng.next() % 9);
        let damaged = rng.one_in(3).then(|| rng.next());
        let terms = &world.plan.terms;
        let identity = self.keys.identity();
        let mut envelope = Envelope::seal(identity, terms, self.role, number, body).unwrap();
        if let Some(seed) = damaged {
            let sealed = serde_json::to_value(&envelope).unwrap();
            // A transport drops what is no message.
            let Ok(read) = Envelope::from_json(&Damage::new(seed, 1).of(&sealed)) else {
                return;
            };
            envelope = read;
        }
        world.happened("a rogue signed its words with something else in them");
        self.post(world, envelope);
    }

    fn post(&mut self, world: &mut World, envelope: Envelope) {
        let (least, most) = world.mail_takes;
        let arrives = world.now() + world.rng.range(least, most);
        world.posted += 1;
        let number = world.posted;
        world
            .mail
            .insert((arrives, number), (self.role.peer(), envelope));
    }

    /// Say something once a minute, five times in all.
    fn repeat(&mut self, world: &mut World, what: &'static str, body: impl FnOnce(&Self) -> Body) {
        let now = world.now() / 1_000;
        let said = self.said.entry(what).or_insert((0, 0));
        if said.1 < 5 && now - said.0 >= 60 {
            *said = (now, said.1 + 1);
            let body = body(self);
            let kind = body.kind();
            world.tell(|| format!("the rogue says {kind:?}, {what}"));
            self.say(world, body);
        }
    }

    fn hear(&mut self, world: &mut World) {
        let (now, role) = (world.now(), self.role);
        let terms = world.plan.terms.clone();
        world.mail.retain(|(arrives, _), (to, envelope)| {
            let arrived = *arrives <= now && *to == role;
            if arrived {
                let body = envelope.open(&terms, role.peer()).unwrap();
                if !self.heard.contains(body) {
                    self.heard.push(body.clone());
                }
            }
            !arrived
        });
    }

    /// The first entry that the peer told of, and its pre-signature.
    fn told(&self) -> Option<(Hash, Option<[u8; 65]>)> {
        self.heard.iter().find_map(|body| match body {
            Body::LongFunded {
                entry_id,
                pre_signature,
            }
            | Body::ShortFunded {
                entry_id,
                pre_signature,
            } => Some((*entry_id, Some(*pre_signature))),
            Body::NomFunded { entry_id } => Some((*entry_id, None)),
            _ => None,
        })
    }

    /// Call the contract, as itself or as someone else.
    fn call(
        &self,
        world: &mut World,
        proxy: bool,
        (token, amount): (crate::nom::TokenStandard, u128),
        data: Vec<u8>,
    ) -> Option<Hash> {
        let stranger = stranger(world);
        let user = match proxy {
            true => &stranger,
            false => self.keys.account(),
        };
        let contradicts = self.ways.contradicts && !proxy;
        world.nom.calls(user, (token, amount), data, contradicts)
    }

    /// Fund its entry as `terms` say, or otherwise.
    fn create(
        &mut self,
        world: &mut World,
        (token, amount, expiry): (crate::nom::TokenStandard, u128, i64),
        (point_type, lock): (PointType, &[u8]),
        destination: Address,
    ) {
        // The one that is right comes second, if there are two.
        let bad = self
            .ways
            .entry
            .filter(|_| self.entries.is_empty() || !self.ways.twice);
        let mut funded = (
            token,
            amount,
            expiry,
            point_type,
            lock.to_vec(),
            destination,
        );
        match bad {
            Some(BadEntry::Amount(more)) => {
                funded.1 = amount.checked_add_signed(more.into()).unwrap()
            }
            Some(BadEntry::Token) => funded.0 = if token == ZNN { QSR } else { ZNN },
            Some(BadEntry::Expiry(later)) => funded.2 += later,
            Some(BadEntry::PointType) if point_type == PointType::Bip340 => {
                let point = self.keys.adaptor().unwrap_or([0x02; 33]);
                (funded.3, funded.4) = (PointType::Secp256k1Point, point.to_vec());
            }
            Some(BadEntry::PointType) => {
                (funded.3, funded.4) = (PointType::Bip340, lock[1..].to_vec());
            }
            Some(BadEntry::Lock) => {
                // The next one that is a key: the contract takes no other.
                let is_key = |point: &[u8]| {
                    let (kind, point) = (point_type as u8, point.to_vec());
                    Lock { kind, point }.is_valid()
                };
                let last = funded.4.len() - 1;
                funded.4[last] ^= 1;
                while !is_key(&funded.4) {
                    funded.4[last] = funded.4[last].wrapping_add(1);
                }
            }
            Some(BadEntry::Destination) => funded.5 = self.keys.account().address(),
            Some(BadEntry::Anyone) if point_type == PointType::Bip340 => funded.5 = [0; 20],
            Some(BadEntry::Anyone) | None => {}
        }
        let call = Call::Create {
            expiry: funded.2,
            lock: Lock {
                kind: funded.3 as u8,
                point: funded.4,
            },
            destination: funded.5,
            reclaim: self.ways.signs.then(|| RECLAIMS.lock()),
        };
        let data = call.data();
        if let Some(entry) = self.call(world, false, (funded.0, funded.1), data) {
            world.tell(|| format!("the rogue funds {}, {bad:?}", encode_short(&entry)));
            self.entries.push(entry);
        }
    }

    /// Whether to fund now: once, or twice, or again if a branch that lost took
    /// the first one with it.
    fn wants_an_entry(&mut self, world: &World) -> bool {
        self.entries.retain(|entry| world.nom.has(entry));
        self.entries.len() < if self.ways.twice { 2 } else { 1 }
    }

    /// Take back what it funded, from around `expiry` on.
    fn reclaim(&mut self, world: &mut World, expiry: i64) {
        let now = world.now() / 1_000;
        let rng = &mut self.rng;
        // Bob wants to see Alice's Unlock first, and she wants to be before his.
        let expiry = match (self.role, self.ways.entry) {
            (Role::Alice, Some(BadEntry::Expiry(later))) => expiry + later,
            _ => expiry,
        };
        let from = *self
            .due
            .entry("reclaim")
            .or_insert_with(|| expiry + rng.range(-15, 60));
        if now < from || self.ways.leaves {
            return;
        }
        for entry in self.entries.clone() {
            let waits = world.nom.waits_for(self.keys.account());
            let Some(terms) = world.nom.entry(&entry).filter(|_| !waits) else {
                continue;
            };
            let signature = self.ways.signs.then(|| {
                let message = reclaim_message(nom::CHAIN, RECLAIMS.kind, terms);
                RECLAIMS.witness(message)
            });
            let id = entry;
            let data = Call::Reclaim { id, signature }.data();
            self.call(world, false, (ZNN, 0), data);
        }
    }

    /// Unlock the peer's entry with `witness`.
    fn unlock(
        &mut self,
        world: &mut World,
        entry: &Hash,
        point_type: PointType,
        witness: impl FnOnce(&Self) -> Vec<u8>,
    ) {
        let proxy = self.ways.by_proxy;
        let account = self.keys.account().address();
        let stranger = stranger(world);
        let waits = match proxy {
            true => world.nom.waits_for(&stranger),
            false => world.nom.waits_for(self.keys.account()),
        };
        if waits || world.nom.entry(entry).is_none() {
            return;
        }
        let witness = witness(self);
        let data = match proxy {
            true => abi::proxy_unlock(entry, &account, point_type, &witness),
            false => abi::unlock(entry, point_type, &witness),
        };
        world.tell(|| format!("the rogue unlocks {}", encode_short(entry)));
        if self.ways.pillar && self.ways.hides {
            let user = if proxy {
                &stranger
            } else {
                self.keys.account()
            };
            world.nom.hands(0, user, &data.unwrap(), 1);
            world.happened("only the rogue's pillar got an Unlock");
            return;
        }
        self.call(world, proxy, (ZNN, 0), data.unwrap());
    }

    /// Whether anyone can read `t` in an Unlock of one of its entries.
    fn sees_t(&self, world: &World) -> bool {
        self.unlock_seen(world).is_some()
    }

    /// An Unlock of one of its entries that some node has.
    fn unlock_seen(&self, world: &World) -> Option<abi::DecodedUnlock> {
        let unlocks = |data: &[u8]| {
            let call = abi::decode_unlock(data)?;
            self.entries.contains(&call.id).then_some(call)
        };
        let block = world
            .nom
            .finds_a_call(|block| unlocks(&block.data).is_some())?;
        unlocks(&block.data)
    }

    /// Have someone else send the peer's own Unlock, for the peer.
    fn copy(&mut self, world: &mut World) {
        if !self.ways.copies || self.copied {
            return;
        }
        let Some(call) = self.unlock_seen(world) else {
            return;
        };
        self.copied = true;
        let to = world.party(self.role.peer()).account;
        let point_type = match call.witness.len() {
            64 => PointType::Bip340,
            _ => PointType::Secp256k1Point,
        };
        world.tell(|| "someone else sends a copy of the peer's Unlock".into());
        world.happened("someone else sent a copy of an Unlock");
        let data = abi::proxy_unlock(&call.id, &to, point_type, &call.witness).unwrap();
        self.call(world, true, (ZNN, 0), data);
    }

    /// v1b: show Bob more Unlocks than he keeps, by his node alone, and take his
    /// entry with another one as soon as it is there.
    fn show_decoys(&mut self, world: &mut World) {
        if !self.ways.decoys || self.role == Role::Bob {
            return;
        }
        let bob = world.party(Role::Bob);
        let (account, node) = (bob.account, bob.node);
        let is_his =
            |block: &nom::Block| block.account == account && block.data.starts_with(&abi::CREATE);
        let Some(create) = world.nom.finds_a_call(is_his) else {
            return;
        };
        let point_type = PointType::Secp256k1Point;
        if !self.decoyed {
            let data = abi::unlock(&create.hash, point_type, &self.scalar).unwrap();
            let taken = world.nom.hands(node, self.keys.account(), &data, 9);
            self.decoyed = taken > 0;
            world.tell(|| format!("the rogue shows Bob {taken} decoys"));
        }
        if self.due.contains_key("unlock") || world.nom.entry_of(&account).is_none() {
            return;
        }
        // From now on her Unlock is due, and someone else sends it.
        self.ways.by_proxy = true;
        self.due.insert("unlock", 0);
    }

    /// v1b: an Unlock that gets in no later than the Create of Bob's entry. The
    /// contract refuses it, and Bob can read `t` in it.
    fn unlock_early(&mut self, world: &mut World) {
        if !self.ways.early || self.was_early || self.ways.decoys {
            return;
        }
        let account = world.party(Role::Bob).account;
        let is_his =
            |block: &nom::Block| block.account == account && block.data.starts_with(&abi::CREATE);
        let Some(create) = world.nom.finds_a_call(is_his) else {
            return;
        };
        self.was_early = true;
        let point_type = PointType::Secp256k1Point;
        let to = self.keys.account().address();
        let proxy = self.ways.by_proxy;
        let data = match proxy {
            true => abi::proxy_unlock(&create.hash, &to, point_type, &self.scalar),
            false => abi::unlock(&create.hash, point_type, &self.scalar),
        };
        if self.call(world, proxy, (ZNN, 0), data.unwrap()).is_some() {
            world.happened("an Unlock went out as early as the Create");
        }
    }

    /// Pay the peer something that nobody asked for: an entry for them that
    /// someone else unlocks.
    fn give(&mut self, world: &mut World) {
        let now = world.now() / 1_000;
        if self.given >= 2 * self.ways.gifts || !self.is_due("gift", now, now + 1_200) {
            return;
        }
        let secret = [0x31; 32];
        let to = world.party(self.role.peer()).account;
        if self.given.is_multiple_of(2) {
            let key = ::bitcoin::secp256k1::SecretKey::from_slice(&secret).unwrap();
            let secp = ::bitcoin::secp256k1::Secp256k1::signing_only();
            let point = ::bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &key).serialize();
            let data = abi::create(now + 600, PointType::Secp256k1Point, &point, &to).unwrap();
            let amount = [1, 70, 100][self.rng.range(0, 2) as usize];
            let token = [ZNN, QSR][self.rng.range(0, 1) as usize];
            if let Some(gift) = self.call(world, true, (token, amount), data) {
                world.gifts.push(gift);
                self.given += 1;
            }
        } else if let Some(gift) = world.gifts.last().copied()
            && world.nom.entry(&gift).is_some()
        {
            let data = abi::proxy_unlock(&gift, &to, PointType::Secp256k1Point, &secret).unwrap();
            self.call(world, true, (ZNN, 0), data);
            self.given += 1;
            self.due.remove("gift");
        }
    }

    fn give_up(&mut self, world: &mut World) {
        let now = world.now() / 1_000;
        if self.ways.aborts.is_some_and(|after| now >= START + after) {
            let reason = AbortReason::Declined;
            self.repeat(world, "to give up", |_| Body::Abort { reason });
        }
    }

    /// Tell of an entry: wrong, right, or one after the other.
    fn tell(
        &mut self,
        world: &mut World,
        until: i64,
        body: impl Fn(&Self, Option<BadWord>) -> Body,
    ) {
        let now = world.now() / 1_000;
        if !self.is_due("tell", now, until) {
            return;
        }
        let bad = self.ways.word;
        match self.ways.both {
            Some(first) => {
                let (one, other) = match first {
                    true => (bad.or(Some(BadWord::Entry)), None),
                    false => (None, bad.or(Some(BadWord::Entry))),
                };
                self.repeat(world, "the first way", |rogue| body(rogue, one));
                if self.is_due("tell otherwise", now, until) {
                    self.repeat(world, "the other way", |rogue| body(rogue, other));
                }
            }
            None => self.repeat(world, "of its leg", |rogue| body(rogue, bad)),
        }
    }

    /// How many milliseconds pass until its next turn. It is quick when seconds
    /// count.
    pub(super) fn pause(&self, world: &World) -> i64 {
        let expiries = match &world.plan.terms {
            Terms::V1a(agreement) => [agreement.short.expiry, agreement.long.expiry],
            Terms::V1b(agreement) => [agreement.nom.expiry; 2],
        };
        let now = world.now() / 1_000;
        let is_near = |expiry| (expiry - 600..expiry + 60).contains(&now);
        let usual = world.plan.poll[self.role as usize];
        1_000
            * if expiries.into_iter().any(is_near) {
                2
            } else {
                usual
            }
    }

    pub(super) fn turn(&mut self, world: &mut World) {
        self.hear(world);
        self.give(world);
        self.give_up(world);
        self.babble(world);
        self.garble(world);
        self.copy(world);
        match (world.plan.terms.clone(), self.role) {
            (Terms::V1a(agreement), role) => self.nom_turn(world, &agreement, role),
            (Terms::V1b(agreement), Role::Alice) => {
                self.show_decoys(world);
                self.unlock_early(world);
                self.alice_turn(world, &agreement);
            }
            (Terms::V1b(agreement), Role::Bob) => self.bob_turn(world, &agreement),
        }
    }

    /// v1a, for either role.
    fn nom_turn(&mut self, world: &mut World, agreement: &Agreement, role: Role) {
        let now = world.now() / 1_000;
        let (own, peers) = match role {
            Role::Alice => (LegId::Long, LegId::Short),
            Role::Bob => (LegId::Short, LegId::Long),
        };
        let peer = world.party(role.peer()).account;
        let (leg, deadline) = match role {
            Role::Alice => {
                self.repeat(world, "to begin", |_| Body::Offer {
                    agreement: Box::new(Terms::V1a(agreement.clone())),
                });
                (&agreement.long, agreement.alice_fund_deadline())
            }
            Role::Bob => {
                self.repeat(world, "to begin", |_| Body::Accept {});
                (&agreement.short, agreement.bob_fund_deadline())
            }
        };
        let ready = role == Role::Alice || self.told().is_some();
        if ready && self.wants_an_entry(world) && self.is_due("fund", now, deadline) {
            self.create(
                world,
                (leg.token, leg.amount, leg.expiry),
                (
                    PointType::Bip340,
                    &crate::session::lock::lock(agreement, own).unwrap(),
                ),
                peer,
            );
        }
        if let Some(entry) = self.entries.last().copied() {
            let until = match role {
                Role::Alice => agreement.bob_fund_deadline(),
                Role::Bob => agreement.alice_unlock_deadline(),
            };
            self.tell(world, until, |rogue, bad| {
                let entry_id = match bad {
                    Some(BadWord::Entry) => [0x5a; 32],
                    _ => entry,
                };
                let of = match bad {
                    Some(BadWord::Elsewhere) => [0x5b; 32],
                    _ => entry_id,
                };
                let secret = rogue.keys.lock_secret();
                let mut pre_signature =
                    nom_pair::pre_sign(agreement, own, &of, secret, &[0xaa; 32]).unwrap();
                if matches!(
                    bad,
                    Some(BadWord::Signature | BadWord::Funding | BadWord::Claim)
                ) {
                    pre_signature[64] ^= 1;
                }
                match role {
                    Role::Alice => Body::LongFunded {
                        entry_id,
                        pre_signature,
                    },
                    Role::Bob => Body::ShortFunded {
                        entry_id,
                        pre_signature,
                    },
                }
            });
        }
        let knows = role == Role::Alice || self.sees_t(world);
        if let Some((entry, Some(pre))) = self.told()
            && knows
            && !self.ways.leaves
            && self.is_due("unlock", now, agreement.leg(peers).expiry)
        {
            self.unlock(world, &entry, PointType::Bip340, |rogue| {
                let secret = &rogue.secret;
                let signature = nom_pair::complete(agreement, peers, &entry, &pre, secret);
                signature.unwrap().to_vec()
            });
        }
        self.reclaim(world, leg.expiry);
    }

    /// v1b: Bob, who funds tokens and claims bitcoin.
    fn bob_turn(&mut self, world: &mut World, agreement: &BitcoinAgreement) {
        let now = world.now() / 1_000;
        self.repeat(world, "to begin", |_| Body::Accept {});
        let offered = self.heard.iter().find_map(|body| match body {
            Body::BtcFunded {
                funding,
                template,
                pre_signature,
                ..
            } => Some((funding.clone(), template.clone(), *pre_signature)),
            _ => None,
        });
        let Some((funding, template, pre)) = offered else {
            return;
        };
        let alice = world.party(Role::Alice).account;
        if self.wants_an_entry(world) && self.is_due("fund", now, agreement.bob_fund_deadline()) {
            self.create(
                world,
                (
                    agreement.nom.token,
                    agreement.nom.amount,
                    agreement.nom.expiry,
                ),
                (PointType::Secp256k1Point, &agreement.adaptor),
                alice,
            );
        }
        if let Some(entry) = self.entries.last().copied() {
            self.tell(world, agreement.alice_unlock_deadline(), move |_, bad| {
                let entry_id = match bad {
                    Some(_) => [0x5a; 32],
                    None => entry,
                };
                Body::NomFunded { entry_id }
            });
        }
        let locktime = i64::from(agreement.bitcoin.locktime);
        if self.sees_t(world) && !self.ways.leaves && self.is_due("claim", now, locktime) {
            if self.spend.is_none() {
                let claim = self.sign_claim(agreement, &funding, &template, &pre);
                self.spend = Some(claim);
            }
            self.pay(world, &agreement.bitcoin.bob_output_key, self.ways.cheap);
            let bitcoin = world.bitcoin.as_ref().unwrap();
            let waits = !bitcoin.mined(&self.spend.as_ref().unwrap().compute_txid());
            if waits && bitcoin.is_over(locktime) {
                world.happened("a claim still waited when the refund opened");
            }
        }
        self.reclaim(world, agreement.nom.expiry);
    }

    fn sign_claim(
        &self,
        agreement: &BitcoinAgreement,
        funding: &[u8],
        template: &[u8],
        pre: &[u8; 65],
    ) -> Transaction {
        let key = VerificationKey::from_bytes(agreement.bitcoin.alice_key).unwrap();
        let adaptor = AdaptorPoint::from_bytes(agreement.adaptor).unwrap();
        let sighash =
            bitcoin_pair::verify_claim_offer(agreement, funding, 0, template, pre).unwrap();
        let pre = PreSignature::from_bytes(pre).unwrap();
        let pre = pre.verify(&key, &adaptor, &sighash).unwrap();
        let alice = pre.complete(&self.secret).unwrap();
        let secret = self.keys.bitcoin_secret();
        let claim =
            bitcoin_pair::sign_claim(agreement, funding, template, &alice, secret, &[0xaa; 32]);
        deserialize(&claim.unwrap()).unwrap()
    }

    /// Hand its claim or refund to the miner, with a child that pays `how`.
    fn pay(&self, world: &mut World, key: &[u8; 32], how: Option<BadFee>) {
        let spend = self.spend.as_ref().unwrap();
        let value = spend.output[0].value.to_sat();
        let mut child = Transaction {
            version: spend.version,
            lock_time: ::bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(spend.compute_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[[0x01; 64]]),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value - HEAVY_SAT),
                script_pubkey: p2tr(key),
            }],
        };
        if matches!(how, Some(BadFee::Heavy)) {
            child.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(vec![0x6a; 20_000]),
            });
        }
        let child = (!matches!(how, Some(BadFee::Agreed))).then_some(&child);
        let bitcoin = world.bitcoin.as_mut().unwrap();
        bitcoin.hand_in(spend, child);
    }

    /// v1b: Alice, who funds bitcoin and unlocks tokens.
    fn alice_turn(&mut self, world: &mut World, agreement: &BitcoinAgreement) {
        let now = world.now() / 1_000;
        self.repeat(world, "to begin", |_| Body::Offer {
            agreement: Box::new(Terms::V1b(agreement.clone())),
        });
        if self.funding.is_none() {
            let mut funding = v1b::funding(agreement);
            match self.ways.funding {
                Some(BadFunding::Amount(more)) => {
                    let value = agreement
                        .bitcoin
                        .amount_sat
                        .checked_add_signed(more)
                        .unwrap();
                    funding.output[0].value = Amount::from_sat(value);
                }
                Some(BadFunding::Script) => {
                    let mut script = funding.output[0].script_pubkey.to_bytes();
                    script[33] ^= 1;
                    funding.output[0].script_pubkey = ScriptBuf::from_bytes(script);
                }
                Some(BadFunding::Unpaid) => funding.output.push(TxOut {
                    value: Amount::from_sat(v1b::FUNDING_FEE - 200),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                }),
                Some(BadFunding::Spent) | None => {}
            }
            self.funding = Some(funding);
        }
        let funding = self.funding.clone().unwrap();
        let is_due = self.is_due("fund", now, agreement.alice_fund_deadline());
        let bitcoin = world.bitcoin.as_mut().unwrap();
        let is_mined = bitcoin.mined(&funding.compute_txid());
        let is_lost = std::mem::replace(&mut self.was_mined, is_mined) && !is_mined;
        let back = self.ways.takes_back.map(|after| self.due["fund"] + after);
        let spends_again = matches!(self.ways.funding, Some(BadFunding::Spent))
            || self.ways.pounces && is_lost
            || back.is_some_and(|back| now >= back);
        if spends_again && !self.took_back {
            self.took_back = true;
            world.tell(|| "the rogue spends the funding's coin for herself".into());
        }
        let bitcoin = world.bitcoin.as_mut().unwrap();
        if self.took_back {
            let mut other = v1b::other_funding(agreement);
            if !self.ways.again {
                other.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51]);
            }
            bitcoin.hand_in(&other, None);
        } else if is_due {
            bitcoin.hand_in(&funding, None);
        }
        let until = agreement.bob_fund_deadline();
        self.tell(world, until, |rogue, bad| {
            let (agreed, key) = (serialize(&v1b::funding(agreement)), rogue.keys.bitcoin());
            let (vout, template, pre_signature) =
                bitcoin_pair::pre_sign_claim(agreement, &agreed, key, &[0xaa; 32]).unwrap();
            let mut body = (serialize(&funding), vout, template, pre_signature);
            match bad {
                Some(BadWord::Entry) => body.1 = 1,
                Some(BadWord::Signature) => body.3[64] ^= 1,
                Some(BadWord::Elsewhere) => {
                    let other = serialize(&v1b::other_funding(agreement));
                    let signed = bitcoin_pair::pre_sign_claim(agreement, &other, key, &[0xaa; 32]);
                    let (vout, template, pre_signature) = signed.unwrap();
                    body = (other, vout, template, pre_signature);
                }
                Some(BadWord::Funding) => {
                    let last = body.0.len() - 5;
                    body.0[last] ^= 1;
                }
                Some(BadWord::Claim) => {
                    let last = body.2.len() - 5;
                    body.2[last] ^= 1;
                }
                None => {}
            }
            Body::BtcFunded {
                funding: body.0,
                vout: body.1,
                template: body.2,
                pre_signature: body.3,
            }
        });
        // Bob need not tell her of his entry: its id is there for all to see.
        let bob = world.party(Role::Bob).account;
        if let Some(entry) = world.nom.entry_of(&bob)
            && !self.ways.leaves
            && self.is_due("unlock", now, agreement.nom.expiry)
        {
            let witness = |rogue: &Self| rogue.scalar.to_vec();
            self.unlock(world, &entry, PointType::Secp256k1Point, witness);
        }
        let bitcoin = world.bitcoin.as_ref().unwrap();
        if bitcoin.is_over(agreement.bitcoin.locktime.into()) {
            let other = v1b::other_funding(agreement);
            if bitcoin.mined(&other.compute_txid()) {
                self.funding = Some(other);
            }
            if now < agreement.bitcoin.locktime.into() {
                world.happened("a refund opened before its time");
            }
            if self.spend.is_none() {
                let funding = serialize(self.funding.as_ref().unwrap());
                let secret = self.keys.bitcoin_secret();
                let refund =
                    bitcoin_pair::sign_refund(agreement, &funding, secret, &[0xaa; 32]).ok();
                self.spend = refund.map(|refund| deserialize(&refund).unwrap());
            }
            if self.spend.is_some() {
                self.pay(world, &agreement.bitcoin.alice_output_key, None);
            }
        }
    }
}

/// What is wrong with how the run ended for the party that runs the engine, if
/// anything is.
fn wrong(run: &Run, role: Role) -> Option<String> {
    let mut world = run.world.borrow_mut();
    let account = world.party(role).account;
    let rogue = world.party(role.peer()).account;
    let ledger = Rc::clone(&world.nom.longest().ledger);
    let contract = &ledger.contract;
    let ended: Vec<_> = contract.ended.values().collect();
    let own: Vec<End> = ended
        .iter()
        .filter(|(entry, _)| entry.creator == account)
        .map(|(_, end)| *end)
        .collect();
    let open = contract.entries.values();
    let open = open.filter(|entry| entry.creator == account).count();
    // What the rogue paid with, and what of that was agreed.
    let paid: Vec<_> = ended
        .iter()
        .filter(|(entry, end)| {
            entry.creator == rogue && entry.destination == account && *end == End::Unlocked
        })
        .map(|(entry, _)| (entry.token, entry.amount))
        .collect();
    let (token, amount) = match (&world.plan.terms, role) {
        (Terms::V1a(agreement), Role::Alice) => (agreement.short.token, agreement.short.amount),
        (Terms::V1a(agreement), Role::Bob) => (agreement.long.token, agreement.long.amount),
        (Terms::V1b(agreement), _) => (agreement.nom.token, agreement.nom.amount),
    };
    let tokens = paid.contains(&(token, crate::nom::amount_from_u128(amount)));
    // How its own leg ended, and whether it got the other one.
    let entry = match own[..] {
        _ if open > 0 => LegEnd::Open,
        [] => LegEnd::NotFunded,
        [End::Unlocked] => LegEnd::Redeemed,
        [End::Reclaimed] => LegEnd::Reclaimed,
        _ => return Some(format!("locked funds twice: {own:?}")),
    };
    let (end, got) = match (&world.plan.terms, &world.bitcoin, role) {
        (Terms::V1b(agreement), Some(bitcoin), Role::Alice) => {
            let output = v1b::contract_output(agreement);
            let end = match bitcoin.spender(output) {
                Some(spend) if spend.input[0].witness.len() == 3 => LegEnd::Reclaimed,
                Some(_) => LegEnd::Redeemed,
                None if bitcoin.mined(&output.txid) => LegEnd::Open,
                None => LegEnd::NotFunded,
            };
            (end, tokens)
        }
        (Terms::V1b(agreement), Some(bitcoin), Role::Bob) => {
            let script = p2tr(&agreement.bitcoin.bob_output_key);
            (entry, bitcoin.paid_to(script.as_bytes()) > 0)
        }
        _ => (entry, tokens),
    };
    // Every payout is received for good. Only gifts can stay.
    let deep = world
        .nom
        .below(world.plan.terms.confirmations() as usize - 1);
    let left = ledger.left_behind(&deep, &account);
    let is_gift = |call: &Rc<nom::Block>| {
        let call = abi::decode_unlock(&call.data);
        call.is_some_and(|call| world.gifts.contains(&call.id))
    };
    let leaves_a_payout = left.into_iter().any(|call| !is_gift(call));
    let process = &run.processes[role as usize];
    let summary = process.finished;
    let (told, told_of_the_other) = match (summary, role) {
        (None, _) => (None, None),
        (Some(summary), Role::Alice) => (Some(summary.long), Some(summary.short)),
        (Some(summary), Role::Bob) => (Some(summary.short), Some(summary.long)),
    };
    // It cannot tell a leg that someone else unlocked for it from one that the
    // rogue took back.
    let copied = run.rogue.as_ref().is_some_and(|rogue| rogue.copied);
    let says_it_got = told_of_the_other == Some(LegEnd::Redeemed);
    let is_valid = match (&world.plan.terms, &world.bitcoin) {
        (Terms::V1b(agreement), Some(bitcoin)) => {
            let spend = bitcoin.spender(v1b::contract_output(agreement));
            spend.is_none_or(|spend| v1b::is_valid(agreement, spend))
        }
        _ => true,
    };
    // Each token that it paid is in a leg that ended, and each that it got came
    // from one. Gifts are more.
    let (gives, gets) = match (&world.plan.terms, role) {
        (Terms::V1a(a), Role::Alice) => (Some(&a.long), Some(&a.short)),
        (Terms::V1a(a), Role::Bob) => (Some(&a.short), Some(&a.long)),
        _ => (None, None),
    };
    let has_its_tokens = !world.gifts.is_empty()
        || match (gives, gets, &world.plan.terms) {
            (Some(gives), Some(gets), _) => {
                let paid = if end == LegEnd::Redeemed {
                    gives.amount as i128
                } else {
                    0
                };
                let won = if got { gets.amount as i128 } else { 0 };
                world.nom.change(&account, gives.token) == -paid
                    && world.nom.change(&account, gets.token) >= won
            }
            (_, _, Terms::V1b(agreement)) => {
                let amount = agreement.nom.amount as i128;
                let should = match role {
                    Role::Alice if tokens => amount,
                    Role::Bob if entry == LegEnd::Redeemed => -amount,
                    _ => 0,
                };
                let change = world.nom.change(&account, agreement.nom.token);
                change == should || role == Role::Alice && change > should
            }
            _ => true,
        };
    // Each block of the rogue's that leaves its spend out can make it offer
    // twice as much, and no more. Shortly before Alice's refund opens, Bob
    // offers more at once. Their blocks can say that it is two hours later.
    let dear = match (&world.plan.terms, &world.bitcoin, role) {
        (Terms::V1b(agreement), Some(chain), _) => {
            let time = chain.time_of_spend(v1b::contract_output(agreement));
            let early = i64::from(agreement.bitcoin.locktime) - 16_200;
            let own = match role {
                Role::Alice => end == LegEnd::Reclaimed,
                Role::Bob => got && time.is_some_and(|time| time < early),
            };
            // A claim with a child pays much in all. It waits if the child is large and
            // so pays little for each byte, or if it has come after the last block. A
            // refund that takes its place has to pay more than that, and an offer can be
            // twice as much as one that was too little.
            let outbids = role == Role::Alice
                && run.rogue.as_ref().is_some_and(|rogue| {
                    rogue.spend.is_some() && !matches!(rogue.ways.cheap, Some(BadFee::Agreed))
                });
            let against = match outbids {
                true => HEAVY_SAT + agreement.bitcoin.fee_sat,
                false => 0,
            };
            own && v1b::too_dear(&world, role, chain.left_out + chain.undone, against)
        }
        _ => false,
    };
    let what = if run.noted(role, unseen::NOTE) {
        "reads of an Unlock that it did not miss"
    } else if process.lost != (end == LegEnd::Redeemed && !got) {
        "is wrong about a loss"
    } else if end == LegEnd::Redeemed && !got {
        "paid and got nothing"
    } else if end == LegEnd::Open {
        "left its funds"
    } else if summary.is_none() {
        "is not done"
    } else if leaves_a_payout {
        "left a payout"
    } else if told != Some(end) || says_it_got && !got || got && !says_it_got && !copied {
        // The copy excuses only that it takes a leg that it got for reclaimed.
        "tells it wrong"
    } else if !has_its_tokens {
        "has other tokens than it should"
    } else if !is_valid {
        "took a spend that no node takes"
    } else if world.late_unlock(role) > 0 {
        "had its Unlock confirmed late"
    } else if let Some(what) = process.not_final {
        what
    } else if role == Role::Alice && world.shown_late {
        "showed `t` too late"
    } else if dear {
        "paid far too much for its spend"
    } else {
        return None;
    };
    Some(format!("{what}: {end:?}, got it: {got}, {summary:?}"))
}

/// Let a trouble hit `role`: a rogue has no process that it could.
fn hits(trouble: &mut Trouble, role: Role) {
    if let When::Publishes { role: whose, .. } = &mut trouble.when {
        *whose = role;
    }
    for (_, _, fault) in &mut trouble.faults {
        match fault {
            Fault::Kill { role: whose, .. }
            | Fault::NodeStops(whose)
            | Fault::NodeHangs(whose)
            | Fault::BitcoinHangs(whose)
            | Fault::NodeCutOff(whose)
            | Fault::OwnBranch(whose, _)
            | Fault::NoPillar(whose)
            | Fault::Slow(whose, _)
            | Fault::Lossy(whose, _)
            | Fault::BitcoinStops(whose)
            | Fault::BitcoinCutOff(whose)
            | Fault::DiskFull(whose) => *whose = role,
            Fault::Split { .. }
            | Fault::Late { .. }
            | Fault::Quiet
            | Fault::Full(_)
            | Fault::FullPools(_)
            | Fault::NoMail => {}
        }
    }
}

/// Draws the terms that both parties have in mind.
type Draw = fn(&mut Rng, [&Keystore; 2]) -> Terms;
/// Makes the plan of a swap with the terms, for the network that both had in
/// mind.
type PlanFor = fn(&mut Rng, &Terms, &Terms) -> Plan;

/// Run the swap of `seed` between the engine and a rogue.
fn swap(seed: u64, story: bool, (terms, plan): (Draw, PlanFor), renewed: bool) -> Outcome {
    let role = PARTIES[(seed % 2) as usize];
    let (mut refused, mut twisted) = (Vec::new(), false);
    let mut run = Run::new(seed, story, |rng, keys| {
        let asked = terms(rng, keys);
        let mut offered = asked.clone();
        let mut own = Rng::new(seed ^ 0x0ffe);
        if role == Role::Alice && own.one_in(2) {
            (offered, refused) = offer::haggle(&mut own, &asked);
            twisted = offered != asked;
        }
        let mut plan = plan(rng, &offered, &asked);
        // The rogue is always there. The other one is, too, when it has to be.
        if plan.careless[role.peer() as usize] {
            plan.away[role.peer() as usize] = None;
        }
        plan.away[role as usize] = None;
        plan.careless = [false; 2];
        plan.renewed = renewed;
        plan.stranger = None;
        plan.lonely = None;
        for trouble in &mut plan.troubles {
            hits(trouble, role.peer());
        }
        plan
    });
    let confirmations = run.world.borrow().plan.terms.confirmations();
    if twisted {
        refused.push("Bob took terms that suit a rogue".into());
    }
    for what in refused {
        run.world.borrow_mut().happened(&what);
    }
    let rogue = Rogue::new(&mut run.world.borrow_mut(), role, seed, twisted);
    let is_honest = rogue.ways.is_honest();
    run.rogue = Some(rogue);
    run.go();
    assert!((run.world.borrow().nom.deepest as u64) < confirmations);
    let wrong =
        wrong(&run, role.peer()).map(|wrong| format!("seed {seed}: {:?} {wrong}", role.peer()));
    let summary = run.processes[role.peer() as usize].finished;
    let redeemed = |end| end == LegEnd::Redeemed;
    let settled = summary.is_some_and(|summary| redeemed(summary.long) && redeemed(summary.short));
    let mut world = run.world.borrow_mut();
    if settled && is_honest {
        world.happened("a rogue kept to the agreement");
    }
    if settled && twisted {
        world.happened("a swap with terms that suit a rogue settled");
    }
    if world.nom.old_ones > 0 {
        world.happened("a rogue's momentum took a block that the peer had replaced");
    }
    if world.nom.forked > 0 {
        world.happened("a rogue's momentum took the place of one with a block of the peer");
    }
    if world.bitcoin.as_ref().is_some_and(|chain| chain.undone > 0) {
        world.happened("a rogue's block took the place of one with something of the peer");
    }
    if world.nom.left_out > 0 {
        world.happened("a rogue's momentum left out a block of the peer");
    }
    if let (Terms::V1b(agreement), Some(chain)) = (&world.plan.terms, &world.bitcoin) {
        let other = v1b::other_funding(agreement).compute_txid();
        let (left_out, replaced) = (chain.left_out > 0, chain.mined(&other));
        if left_out {
            world.happened("a rogue's block left out a transaction of the peer");
        }
        if replaced {
            world.happened("another funding of the same output got in");
        }
    }
    drop(world);
    run.outcome(settled, wrong)
}

fn token_swap(seed: u64, story: bool) -> Outcome {
    swap(seed, story, (v1a::terms, v1a::plan_for), false)
}

fn renewed_token_swap(seed: u64, story: bool) -> Outcome {
    swap(seed, story, (v1a::terms, v1a::plan_for), true)
}

fn bitcoin_swap(seed: u64, story: bool) -> Outcome {
    swap(seed, story, (v1b::terms, v1b::plan_for), false)
}

fn renewed_bitcoin_swap(seed: u64, story: bool) -> Outcome {
    swap(seed, story, (v1b::terms, v1b::plan_for), true)
}

/// The engine swaps with a party that does what it likes. `PTLC_WORLD_ROGUE_RUNS`
/// says how many times.
#[test]
fn whole_swaps_with_a_rogue_lose_nothing() {
    sweep(token_swap, "PTLC_WORLD_ROGUE_RUNS", 8);
}

#[test]
fn whole_bitcoin_swaps_with_a_rogue_lose_nothing() {
    sweep(bitcoin_swap, "PTLC_WORLD_ROGUE_RUNS", 4);
}

/// The nodes of both are go-zenon-v1, or some of them are.
#[test]
fn whole_swaps_with_a_rogue_on_new_nodes_lose_nothing() {
    sweep(renewed_token_swap, "PTLC_WORLD_NEW_RUNS", 6);
}

#[test]
fn whole_bitcoin_swaps_with_a_rogue_on_new_nodes_lose_nothing() {
    sweep(renewed_bitcoin_swap, "PTLC_WORLD_NEW_RUNS", 4);
}

/// The story of one run: `PTLC_WORLD_SEED=n`, and `PTLC_WORLD_RENEWED=1` for one
/// on new nodes.
#[test]
#[ignore = "prints one run"]
fn tell_one_swap_with_a_rogue() {
    let swap = [token_swap, renewed_token_swap][number("PTLC_WORLD_RENEWED", 0) as usize];
    let outcome = swap(number("PTLC_WORLD_SEED", 0), true);
    println!("{}\n{:?}", outcome.story.join("\n"), outcome.wrong);
}

#[test]
#[ignore = "prints one run"]
fn tell_one_bitcoin_swap_with_a_rogue() {
    let swap = [bitcoin_swap, renewed_bitcoin_swap][number("PTLC_WORLD_RENEWED", 0) as usize];
    let outcome = swap(number("PTLC_WORLD_SEED", 0), true);
    println!("{}\n{:?}", outcome.story.join("\n"), outcome.wrong);
}

pub(super) fn p2tr(key: &[u8; 32]) -> ScriptBuf {
    let mut script = vec![0x51, 32];
    script.extend(key);
    ScriptBuf::from_bytes(script)
}

/// Someone who sends calls for a rogue.
fn stranger(world: &mut World) -> Account {
    let stranger = Account::from_seed(&mut [0x99; 32]);
    world.nom.fused.insert(stranger.address(), 10_000_000);
    stranger
}

/// Alice hands more Unlocks to Bob's node alone than he keeps in mind, and
/// someone else's takes his entry before his Create is deep. He has never seen
/// the entry, so only that one tells him how it ended. He finds it, and ends
/// with the bitcoin.
#[test]
fn unlocks_that_never_get_in_do_not_keep_bob() {
    let mut run = v1b::quiet_with(1, 7);
    let world = Rc::clone(&run.world);
    let folder = world.borrow().parties[0].folder.clone();
    let keys = Keystore::open(&folder).unwrap();
    assert!(run.until(|run| run.noted(Role::Bob, "prepared CreateShort ")));
    // Alice runs no engine from here on.
    run.processes[0].runtime = None;
    run.processes[0].next = 1_000 * (world.borrow().plan.end + 1);
    let scalar = *keys.adaptor_scalar().unwrap();
    let point_type = PointType::Secp256k1Point;
    let (bob, node) = {
        let mut world = world.borrow_mut();
        let fused = &mut world.nom.fused;
        fused.insert(keys.account().address(), 10_000_000);
        let bob = world.party(Role::Bob);
        (bob.account, bob.node)
    };
    world.borrow_mut().pass(500);
    let create = world
        .borrow()
        .nom
        .finds_a_call(|block| block.account == bob);
    let id = create.unwrap().hash;
    let data = abi::unlock(&id, point_type, &scalar).unwrap();
    let taken = world.borrow_mut().nom.hands(node, keys.account(), &data, 9);
    assert_eq!(taken, 9);
    while world.borrow().nom.entry_of(&bob).is_none() {
        world.borrow_mut().pass(500);
    }
    {
        let mut world = world.borrow_mut();
        let to = keys.account().address();
        let data = abi::proxy_unlock(&id, &to, point_type, &scalar).unwrap();
        let stranger = stranger(&mut world);
        assert!(world.nom.calls(&stranger, (ZNN, 0), data, false).is_some());
    }
    run.go();
    let ended = run.processes[1].finished.unwrap();
    assert_eq!(
        (ended.long, ended.short),
        (LegEnd::Redeemed, LegEnd::Redeemed)
    );
}

/// A quiet v1a swap until Bob's Unlock is out, and a copy of it that someone
/// else sends. It pays more, so it gets in first, and the contract refuses his
/// own.
fn copied_from_bob(confirmations: u64) -> Run {
    let mut run = v1a::quiet(confirmations, 2_000);
    assert!(run.until(|run| run.noted(Role::Bob, "prepared UnlockLong ")));
    let mut world = run.world.borrow_mut();
    let bob = world.party(Role::Bob).account;
    world.pass(500);
    let unlocks =
        |block: &nom::Block| block.account == bob && abi::decode_unlock(&block.data).is_some();
    let call = world.nom.finds_a_call(unlocks).unwrap();
    let call = abi::decode_unlock(&call.data).unwrap();
    let data = abi::proxy_unlock(&call.id, &bob, PointType::Bip340, &call.witness).unwrap();
    let stranger = stranger(&mut world);
    let sent = world.nom.calls(&stranger, (ZNN, 0), data.clone(), false);
    assert!(sent.is_some());
    // The contract has another call in the next momentum, so that Bob waits a
    // little longer for the end of the entry than for that of the payout.
    world.pass(10_000);
    world.nom.calls(&stranger, (ZNN, 0), data, false);
    drop(world);
    run
}

/// The pillars get Bob's Unlock much later than `confirm` allows. That is late, but
/// not if a copy that someone else sent has paid him by then.
#[test]
fn an_unlock_is_not_late_once_a_copy_has_ended_the_entry() {
    for copied in [false, true] {
        let mut run = v1a::quiet(2, 2_000);
        assert!(run.until(|run| run.noted(Role::Bob, "prepared UnlockLong ")));
        let mut world = run.world.borrow_mut();
        let (bob, node) = {
            let bob = world.party(Role::Bob);
            (bob.account, bob.node)
        };
        let unlocks =
            |block: &nom::Block| block.account == bob && abi::decode_unlock(&block.data).is_some();
        let call = world.nom.finds_a_call(unlocks).unwrap();
        let call = abi::decode_unlock(&call.data).unwrap();
        for pillar in 0..3 {
            world.nom.disconnect(node, pillar);
        }
        world.nom.forget_elsewhere(node, &bob, 0);
        if copied {
            let data = abi::proxy_unlock(&call.id, &bob, PointType::Bip340, &call.witness);
            let stranger = stranger(&mut world);
            let sent = world.nom.calls(&stranger, (ZNN, 0), data.unwrap(), false);
            assert!(sent.is_some());
        }
        world.pass(1_000 * (v1a::CONFIRM + 100));
        assert_eq!(world.nom.called_at(&bob, &abi::UNLOCK), None);
        assert_eq!(world.nom.unlocked_at(&call.id).is_some(), copied);
        for pillar in 0..3 {
            world.nom.connect(node, pillar);
        }
        world.pass(60_000);
        assert!(world.nom.called_at(&bob, &abi::UNLOCK).is_some());
        assert_eq!(world.late_unlock(Role::Bob) > 0, !copied);
    }
}

/// The payout of an Unlock that someone else sent is no payout of a send of
/// Bob's. He stays until its receive is deep all the same, also if he received
/// it while his session was still running, and if he starts again after that. If
/// no other node has the receive then, he signs it again.
#[test]
fn a_payout_of_a_copied_unlock_is_deep_before_the_end() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Restart {
        Never,
        Received,
        Lost,
    }
    for (confirmations, restart) in [
        (2, Restart::Never),
        (5, Restart::Never),
        (8, Restart::Never),
        (8, Restart::Received),
        (8, Restart::Lost),
    ] {
        let mut run = copied_from_bob(confirmations);
        let world = Rc::clone(&run.world);
        let (bob, node) = {
            let mut world = world.borrow_mut();
            let bob = world.party(Role::Bob);
            (bob.account, bob.node)
        };
        if restart == Restart::Received {
            let received = |_: &Run| {
                let world = world.borrow();
                let chain = world.nom.longest().ledger.chain(&bob).last().cloned();
                chain.is_some_and(|block| block.receives())
            };
            assert!(run.until(received));
        }
        if restart == Restart::Lost {
            assert!(run.until(|run| run.noted(Role::Bob, "receiving payout ")));
            let mut world = world.borrow_mut();
            world.pass(500);
            world.nom.forget_elsewhere(node, &bob, 0);
        }
        if restart != Restart::Never {
            run.processes[1].runtime = None;
        }
        assert!(run.until(|run| run.processes[1].finished.is_some()));
        let world = world.borrow();
        assert_eq!(world.nom.longest().ledger.waiting_for(&bob), 0);
        let depth = (world.nom.longest().time - world.nom.confirmed_at(&bob)) / 10 + 1;
        let context = format!("{confirmations} {restart:?}: {depth}");
        assert!(depth >= confirmations as i64, "{context}");
    }
}

fn encode_short(hash: &Hash) -> String {
    crate::nom::encode::hex(hash)[..12].to_owned()
}
