//! Two swaps of the same two accounts at once, and a peer who shows one entry to
//! both. The lock of an entry says which swap it is for
//! ([`lock`](crate::session::lock)).

use super::{
    trial::{SETTLED, place},
    v1a::quiet_until,
    *,
};
use crate::{
    peer::envelope::EnvelopeError,
    runtime::{Progress, keystore::Card},
    session::{
        LegId,
        agreement::{Agreement, Leg, Party as Side},
        message::Body,
        v1a::{complete, pre_sign},
    },
};
use ::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use ptlc_crypto_core::CompletionSecret;

/// The messages of one party of the second swap.
#[derive(Clone, Default)]
struct Letters {
    inbox: Rc<RefCell<Vec<Envelope>>>,
    sent: Rc<RefCell<Vec<Envelope>>>,
}

impl Transport for Letters {
    fn send(&mut self, envelope: &Envelope) -> io::Result<()> {
        self.sent.borrow_mut().push(envelope.clone());
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Vec<Envelope>> {
        Ok(self.inbox.take())
    }

    fn only(&mut self, _check: Box<dyn Fn(&Envelope) -> Result<(), EnvelopeError>>) {}
}

/// The second swap of a party that has one in the world already, with the same
/// account and another directory. Its peer makes no entry for it, and shows the
/// one of the first swap.
struct Second {
    /// The party's role in the first swap, and in this one.
    first: Role,
    role: Role,
    agreement: Agreement,
    folder: PathBuf,
    runtime: Option<Runtime<Letters>>,
    letters: Letters,
    peer: Keystore,
    /// The peer's secret, where it is Alice.
    secret: [u8; 32],
    entry: Option<Hash>,
    has_taken: bool,
    notes: Vec<String>,
}

const PEERS_SECRET: [u8; 32] = [0x09; 32];

/// The leg that `role` funds.
fn funded(agreement: &Agreement, role: Role) -> &Leg {
    match role {
        Role::Alice => &agreement.long,
        Role::Bob => &agreement.short,
    }
}

/// The directory and keys of another session, in which the party that has the
/// role `first` in the world has the role `role`.
fn another_session(run: &Run, first: Role, role: Role) -> (PathBuf, Keystore) {
    let own = run.world.borrow_mut().party(first).folder.clone();
    let own = std::fs::read(own.join("keys-v1.json")).unwrap();
    let own: Value = serde_json::from_slice(&own).unwrap();
    let seed = crate::rpc::as_hex(own["account_seed"].as_str().unwrap()).unwrap();
    let folder = directory();
    let keys = Keystore::generate(&folder, role, &seed, None).unwrap();
    (folder, keys)
}

fn side(card: &Card) -> Side {
    Side {
        identity: card.identity,
        account: card.account,
    }
}

/// The session in `folder` goes on in a new process, which uses the node of
/// `first`.
fn start(run: &Run, first: Role, folder: &std::path::Path, letters: &Letters) -> Runtime<Letters> {
    let now = acts(run, first);
    let url = format!("http://{first:?}-nom{DOMAIN}").to_lowercase();
    let mut runtime = Runtime::new(
        SessionJournal::open(folder).unwrap(),
        Keystore::open(folder).unwrap(),
        NomClient::new(&url, Limits::default()).unwrap(),
        None,
        letters.clone(),
        now,
    )
    .unwrap();
    runtime.way.assumed = true;
    runtime
}

/// The next calls are those of `first`. Returns the time in seconds.
fn acts(run: &Run, first: Role) -> i64 {
    let mut world = run.world.borrow_mut();
    world.acts = first;
    simulated::hash_rate(world.plan.hashes[first as usize]);
    world.now().div_euclid(1_000)
}

impl Second {
    fn new(run: &Run, first: Role, role: Role) -> Self {
        let peer = run.world.borrow_mut().party(first.peer()).folder.clone();
        let (folder, keys) = another_session(run, first, role);
        let card = keys.card();
        let own = side(&card);

        let Terms::V1a(agreement) = run.world.borrow().plan.terms.clone() else {
            unreachable!()
        };
        let shown = funded(&agreement, first.peer()).clone();
        let timing = agreement.timing;
        let between = (timing.confirm + timing.bob_window) as i64;
        let paid = |expiry| Leg {
            lock_key: card.lock_key,
            expiry,
            ..funded(&agreement, first).clone()
        };
        let other = agreement.party(first.peer()).clone();
        let secret = SecretKey::from_slice(&PEERS_SECRET).unwrap();
        let point = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret);
        let session = [0x5f; 32];
        let agreement = match role {
            Role::Alice => Agreement {
                session,
                alice: own,
                bob: other,
                adaptor: card.adaptor.unwrap(),
                long: paid(shown.expiry + between),
                short: shown,
                ..agreement.clone()
            },
            Role::Bob => Agreement {
                session,
                alice: other,
                bob: own,
                adaptor: point.serialize(),
                short: paid(shown.expiry - between),
                long: shown,
                ..agreement.clone()
            },
        };
        let terms = Terms::V1a(agreement.clone());
        assert_eq!(terms.validate(), Ok(()));
        SessionJournal::begin(&folder, role, terms).unwrap();
        Self {
            first,
            role,
            agreement,
            runtime: None,
            letters: Letters::default(),
            peer: Keystore::open(&peer).unwrap(),
            secret: match role {
                Role::Alice => *keys.adaptor_scalar().unwrap(),
                Role::Bob => PEERS_SECRET,
            },
            folder,
            entry: None,
            has_taken: false,
            notes: Vec::new(),
        }
    }

    fn peer_says(&self, sequence: u64, body: Body) {
        let terms = Terms::V1a(self.agreement.clone());
        let from = self.role.peer();
        let sealed = Envelope::seal(self.peer.identity(), &terms, from, sequence, body);
        self.letters.inbox.borrow_mut().push(sealed.unwrap());
    }

    /// The leg that the peer funds, as far as this swap knows.
    fn peers_leg(&self) -> LegId {
        match self.role {
            Role::Alice => LegId::Short,
            Role::Bob => LegId::Long,
        }
    }

    /// A round of the party, and then what the peer does.
    fn turn(&mut self, run: &Run) -> Option<Progress> {
        let runtime = self
            .runtime
            .get_or_insert_with(|| start(run, self.first, &self.folder, &self.letters));
        let now = acts(run, self.first);
        let done = runtime.round(now);
        self.notes.extend(runtime.take_notes());
        if let Err(error) = &done {
            assert!(runtime.goes_on_after(error), "{error}");
        }
        self.peer_acts(run);
        done.ok().filter(Progress::finished)
    }

    fn peer_acts(&mut self, run: &Run) {
        let shown = run.processes[self.first.peer() as usize].runtime.as_ref();
        let shown = shown.and_then(|peer| peer.session().own_entry());
        if self.entry.is_none()
            && let Some(id) = shown
        {
            self.entry = Some(id);
            let secret = self.peer.lock_secret();
            let pre = pre_sign(&self.agreement, self.peers_leg(), &id, secret, &[7; 32]).unwrap();
            let (entry_id, pre_signature) = (id, pre);
            match self.role {
                Role::Alice => {
                    self.peer_says(0, Body::Accept {});
                    self.peer_says(
                        1,
                        Body::ShortFunded {
                            entry_id,
                            pre_signature,
                        },
                    );
                }
                Role::Bob => self.peer_says(
                    1,
                    Body::LongFunded {
                        entry_id,
                        pre_signature,
                    },
                ),
            }
        }
        // With `t` and the party's pre-signature, the peer takes its leg.
        let shows = |own: &Runtime<Letters>| {
            let mut sends = own.journal.prepared_sends().iter();
            sends.any(|send| send.intent == Intent::UnlockShort)
        };
        let knows = self.role == Role::Bob || self.runtime.as_ref().is_some_and(shows);
        let sent = self.letters.sent.borrow();
        let told = sent.iter().find_map(|envelope| match &envelope.body {
            Body::LongFunded {
                entry_id,
                pre_signature,
            } => Some((LegId::Long, *entry_id, *pre_signature)),
            Body::ShortFunded {
                entry_id,
                pre_signature,
            } => Some((LegId::Short, *entry_id, *pre_signature)),
            _ => None,
        });
        if let Some((leg, id, pre)) = told.filter(|_| knows && !self.has_taken) {
            self.has_taken = true;
            let secret = CompletionSecret::from_mut_bytes(&mut self.secret.clone()).unwrap();
            let witness = complete(&self.agreement, leg, &id, &pre, &secret).unwrap();
            let to = self.peer.account().address();
            let call = abi::proxy_unlock(&id, &to, PointType::Bip340, &witness).unwrap();
            run.world.borrow_mut().nom.stranger_calls(call);
        }
    }
}

/// Both swaps to their ends, where the second one begins after so many turns of
/// the first. How often the party has paid, and been paid.
fn both(run: &mut Run, second: &mut Second, begins: usize) -> (i128, i128) {
    let end = run.world.borrow().plan.end * 1_000 + 3_600_000;
    let (mut turns, mut is_done) = (0, false);
    while run.world.borrow().now() < end {
        let goes_on = run.until(|_| true);
        if !goes_on {
            if is_done {
                break;
            }
            run.world.borrow_mut().pass(8_000);
        }
        turns += 1;
        is_done = is_done || turns > begins && second.turn(run).is_some();
    }
    let (_, account) = place(run, second.first);
    let world = run.world.borrow();
    let Terms::V1a(agreement) = &world.plan.terms else {
        unreachable!()
    };
    let (gave, got) = (
        funded(agreement, second.first),
        funded(agreement, second.first.peer()),
    );
    (
        -world.nom.change(&account, gave.token) / gave.amount as i128,
        world.nom.change(&account, got.token) / got.amount as i128,
    )
}

/// The session begins again with the first version of the agreement.
fn with_the_first_version(run: &Run) {
    let mut world = run.world.borrow_mut();
    let Terms::V1a(agreement) = &mut world.plan.terms else {
        unreachable!()
    };
    agreement.version = 1;
    let terms = world.plan.terms.clone();
    for role in PARTIES {
        let folder = &world.party(role).folder;
        std::fs::remove_file(folder.join("session-v1.journal")).unwrap();
        SessionJournal::begin(folder, role, terms.clone()).unwrap();
    }
}

/// The peer has made one entry, and gets one of the party's: the one of the swap
/// that its entry is for. With the first version of the agreement it got both.
#[test]
fn one_entry_pays_for_one_swap_only() {
    for (version, begins) in [(1, 0), (2, 0), (2, 13), (2, 26)] {
        for (first, role) in PARTIES
            .map(|first| PARTIES.map(|role| (first, role)))
            .concat()
        {
            let mut run = quiet_until(2, 2_000, 3_000);
            if version == 1 {
                with_the_first_version(&run);
            }
            let mut second = Second::new(&run, first, role);
            let came_to = both(&mut run, &mut second, begins);
            let context = format!(
                "version {version}, {first:?}, then {role:?} after {begins}: {:#?} {:#?}",
                run.processes[first as usize].notes, second.notes
            );
            let paid = if version == 1 { 2 } else { 1 };
            assert_eq!(came_to, (paid, 1), "{context}");
            assert_eq!(second.has_taken, version == 1, "{context}");
        }
    }
}

/// Two engines do another swap with the accounts of the first. Either party can
/// be Alice in it.
struct Another {
    /// Whose accounts Alice and Bob have, by their roles in the first swap.
    firsts: [Role; 2],
    runtimes: [Runtime<Letters>; 2],
    ends: [Option<Summary>; 2],
    notes: Vec<String>,
}

impl Another {
    fn new(run: &Run, firsts: [Role; 2]) -> Self {
        let sessions = PARTIES.map(|role| another_session(run, firsts[role as usize], role));
        let cards = [&sessions[0], &sessions[1]].map(|(_, keys)| keys.card());
        let Terms::V1a(agreement) = run.world.borrow().plan.terms.clone() else {
            unreachable!()
        };
        let agreement = Agreement {
            session: [0x5f; 32],
            alice: side(&cards[0]),
            bob: side(&cards[1]),
            adaptor: cards[0].adaptor.unwrap(),
            long: Leg {
                lock_key: cards[0].lock_key,
                ..agreement.long
            },
            short: Leg {
                lock_key: cards[1].lock_key,
                ..agreement.short
            },
            ..agreement
        };
        let alice = Letters::default();
        let bob = Letters {
            inbox: Rc::clone(&alice.sent),
            sent: Rc::clone(&alice.inbox),
        };
        let letters = [alice, bob];
        let runtimes = PARTIES.map(|role| {
            let (folder, _) = &sessions[role as usize];
            SessionJournal::create(folder, role, Terms::V1a(agreement.clone())).unwrap();
            start(run, firsts[role as usize], folder, &letters[role as usize])
        });
        Self {
            firsts,
            runtimes,
            ends: [None; 2],
            notes: Vec::new(),
        }
    }

    fn turn(&mut self, run: &Run) {
        for role in PARTIES.map(|role| role as usize) {
            if self.ends[role].is_some() {
                continue;
            }
            let now = acts(run, self.firsts[role]);
            let done = self.runtimes[role].round(now);
            let notes = self.runtimes[role].take_notes().into_iter();
            self.notes
                .extend(notes.map(|note| format!("{:?}: {note}", PARTIES[role])));
            match done {
                Ok(progress) if progress.finished() => self.ends[role] = Some(progress.summary),
                Ok(_) => {}
                Err(error) => assert!(self.runtimes[role].goes_on_after(&error), "{error}"),
            }
        }
    }
}

/// Swaps of the same two accounts can go on at once, whoever is Alice in them.
#[test]
fn honest_swaps_of_the_same_accounts_go_on_at_once() {
    let [alice, bob] = PARTIES;
    for firsts in [[alice, bob], [bob, alice]] {
        for begins in [0, 10] {
            let mut run = quiet_until(2, 2_000, 600);
            let end = run.world.borrow().plan.end * 1_000;
            let (mut another, mut turns) = (None::<Another>, 0);
            let another = loop {
                assert!(run.world.borrow().now() < end, "{firsts:?} {begins}");
                let goes_on = run.until(|_| true);
                if !goes_on {
                    run.world.borrow_mut().pass(2_000);
                }
                turns += 1;
                if turns > begins {
                    let another = another.get_or_insert_with(|| Another::new(&run, firsts));
                    another.turn(&run);
                }
                let is_over = |another: &Another| another.ends.iter().all(Option::is_some);
                if !goes_on && another.as_ref().is_some_and(is_over) {
                    break another.unwrap();
                }
            };
            for role in PARTIES {
                let context = format!("{firsts:?} {begins} {role:?}: {:#?}", another.notes);
                assert_eq!(super::trial::ended(&run, role), SETTLED, "{context}");
                let end = another.ends[role as usize].unwrap();
                assert_eq!((end.long, end.short), SETTLED, "{context}");
            }
        }
    }
}
