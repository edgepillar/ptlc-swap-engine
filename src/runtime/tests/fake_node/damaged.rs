//! Nodes whose answers are damaged on their way, by a proxy, a full disk or a
//! fault of the node.
//!
//! No answer may stop the process. A panic near a deadline can cost a leg,
//! and one that comes back after each start costs it for good.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::{
    dropped::{ENTRY, alice_may_unlock},
    outage::Swap,
    *,
};
use crate::{
    peer::envelope::Envelope,
    runtime::mailbox::Transport as _,
    session::{
        Event,
        message::{AbortReason, Body},
        tests::{Rng, bitcoin_swap::bitcoin_agreement},
        v1b,
    },
};

/// What happens to a node's answers: one in `one_in` has something wrong.
pub(in crate::runtime::tests) struct Damage {
    rng: Rng,
    one_in: u64,
}

impl Damage {
    pub(in crate::runtime::tests) fn new(seed: u64, one_in: u64) -> Self {
        let rng = Rng::new(seed);
        Self { rng, one_in }
    }

    /// The bytes that arrive for `answer`.
    pub(in crate::runtime::tests) fn of(&mut self, answer: &Value) -> Vec<u8> {
        let rng = &mut self.rng;
        if !rng.one_in(self.one_in) {
            return answer.to_string().into_bytes();
        }
        if rng.one_in(8) {
            let mut bytes = answer.to_string().into_bytes();
            let at = pick(rng, bytes.len());
            match rng.one_in(2) {
                true => bytes.truncate(at),
                false => bytes[at] = rng.next() as u8,
            }
            return bytes;
        }
        let mut answer = answer.clone();
        let mut place = pick(rng, places(&answer));
        change(&mut answer, &mut place, rng);
        answer.to_string().into_bytes()
    }
}

fn pick(rng: &mut Rng, of: usize) -> usize {
    (rng.next() % of as u64) as usize
}

/// How many values `value` holds, itself included.
fn places(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(places).sum(),
        Value::Object(fields) => fields.values().map(places).sum(),
        _ => 0,
    }
}

/// Change the value at `place`, counted from the outside in. Returns whether
/// it was there.
fn change(value: &mut Value, place: &mut usize, rng: &mut Rng) -> bool {
    if *place == 0 {
        *value = odd(value, rng);
        return true;
    }
    *place -= 1;
    match value {
        Value::Array(items) => items.iter_mut().any(|item| change(item, place, rng)),
        Value::Object(fields) => fields.values_mut().any(|field| change(field, place, rng)),
        _ => false,
    }
}

/// Something else than `old`, of the same type now and then.
fn odd(old: &Value, rng: &mut Rng) -> Value {
    if rng.one_in(2) {
        match old {
            Value::Number(number) if number.is_u64() => {
                let number = number.as_u64().unwrap();
                let changed = [
                    number.wrapping_add(1),
                    number.wrapping_sub(1),
                    number.wrapping_mul(1 << 32),
                    number / 2,
                ];
                return json!(changed[pick(rng, 4)]);
            }
            Value::String(text) if !text.is_empty() => {
                let mut text: Vec<char> = text.chars().collect();
                let at = pick(rng, text.len());
                match rng.one_in(2) {
                    true => drop(text.remove(at)),
                    false => text[at] = ['0', 'f', 'G', '\u{e9}'][pick(rng, 4)],
                }
                return json!(text.into_iter().collect::<String>());
            }
            Value::Array(items) if !items.is_empty() => {
                let twice = items.iter().chain(items).cloned().collect();
                return Value::Array(twice);
            }
            Value::Object(fields) if !fields.is_empty() => {
                let mut fields = fields.clone();
                let name = fields.keys().nth(pick(rng, fields.len())).unwrap().clone();
                fields.remove(&name);
                return Value::Object(fields);
            }
            _ => {}
        }
    }
    let odd = [
        Value::Null,
        json!(true),
        json!(0),
        json!(1),
        json!(-1),
        json!(0.5),
        json!(1e300),
        json!(u64::MAX),
        json!(i64::MIN),
        json!(""),
        json!("0"),
        json!("-1"),
        json!("18446744073709551616"),
        json!("00".repeat(32)),
        json!("ff".repeat(32)),
        json!(format!("a{}", "\u{e9}".repeat(40))),
        json!("a".repeat(5_000)),
        json!([]),
        json!([[[]]]),
        json!({}),
    ];
    odd[pick(rng, odd.len())].clone()
}

/// A state of a v1b swap in which a party asks its nodes for something.
type State = (&'static str, fn(&Swap) -> (Role, i64));

const STATES: [State; 10] = [
    ("Alice funds", |swap| {
        let at = swap.agreement.alice_fund_deadline() - 300;
        swap.alice_may_fund(at);
        (Role::Alice, at)
    }),
    ("Alice waits for her funding", |swap| {
        (Role::Alice, swap.alice_funds())
    }),
    ("Alice waits for the entry", |swap| {
        let at = swap.alice_funds();
        let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
        let (vout, template, pre_signature) =
            v1b::pre_sign_claim(&swap.agreement, &swap.funding, alice.bitcoin(), &[0xaa; 32])
                .unwrap();
        let funding = swap.funding.clone();
        swap.journal(
            Role::Alice,
            at + 60,
            [
                Event::BitcoinTx {
                    intent: Intent::FundBitcoin,
                    confirmations: Some(2),
                },
                Event::Sent {
                    body: Body::BtcFunded {
                        funding,
                        vout,
                        template,
                        pre_signature,
                    },
                },
            ],
        );
        (Role::Alice, at + 60)
    }),
    ("Alice unlocks", |swap| {
        alice_may_unlock(swap);
        (Role::Alice, swap.agreement.alice_unlock_deadline() - 200)
    }),
    ("Alice refunds", |swap| {
        swap.alice_funds();
        (Role::Alice, swap.open_refund())
    }),
    ("Bob waits for the funding", |swap| {
        let at = swap.early();
        swap.journal(
            Role::Bob,
            at,
            [Event::Sent {
                body: Body::Accept {},
            }],
        );
        (Role::Bob, at)
    }),
    ("Bob creates", |swap| {
        let at = swap.early();
        swap.bob_creates(at);
        (Role::Bob, at)
    }),
    ("Bob's entry is live", |swap| {
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        (Role::Bob, at + 1)
    }),
    ("Bob claims", |swap| {
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        swap.bob_learns_t(id, at + 2);
        (Role::Bob, at + 2)
    }),
    ("Bob reclaims", |swap| {
        let at = swap.early();
        let id = swap.bob_creates(at);
        swap.entry_is_live(id, at + 1, at + 1);
        (Role::Bob, swap.late())
    }),
];

/// How many random runs start from each state, here and in the other test.
fn runs() -> u64 {
    let runs = std::env::var("PTLC_DAMAGE_RUNS").ok();
    runs.and_then(|runs| runs.parse().ok()).unwrap_or(2)
}

/// One round at `now`. It must not panic, and an error may only fail an
/// action of the round: any other one ends the program.
fn survives(party: &mut Runtime<Mailbox>, now: i64, context: &str) {
    let round = catch_unwind(AssertUnwindSafe(|| party.round(now)));
    match round {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if error.fails_one_action() => {}
        // Her wallet made another transaction than she asked for. Nothing is
        // locked yet.
        Ok(Err(RuntimeError::BitcoinTransaction(_))) if context.starts_with("Alice funds") => {}
        Ok(Err(error)) => panic!("{context} ends the program: {error:?}"),
        Err(_) => panic!("{context} panics"),
    }
}

/// Answers arrive damaged, from one in two to one in forty. No panic follows,
/// nor an error that ends the program. The journal is as good as before.
#[test]
fn damaged_answers_do_not_stop_a_party() {
    for (name, state) in STATES {
        for seed in 1..=runs() {
            let swap = Swap::new(bitcoin_agreement());
            let (role, at) = state(&swap);
            swap.node.lock().unwrap().now = at as u64;
            let mut party = swap.start_at(role, at).unwrap();
            let one_in = [2, 6, 15, 40][seed as usize % 4];
            swap.node.lock().unwrap().damage = Some(Damage::new(seed, one_in));
            *swap.bitcoin_damage.lock().unwrap() = Some(Damage::new(!seed, one_in));
            for second in 0..5 {
                swap.node.lock().unwrap().now = (at + second) as u64;
                let context = format!("{name}, seed {seed}, round {second}");
                survives(&mut party, at + second, &context);
            }
            let state = party.session().clone();
            drop(party);
            let journal = SessionJournal::open(&swap.folders[role as usize]).unwrap();
            assert_eq!(*journal.session(), state, "{name}, seed {seed}");
            swap.end();
        }
    }
}

/// The messages of the swap that the peer sends to `role`, and those of the
/// other profile.
fn messages(swap: &Swap) -> Vec<Body> {
    let alice = Keystore::open(&swap.folders[Role::Alice as usize]).unwrap();
    let (vout, template, pre_signature) =
        v1b::pre_sign_claim(&swap.agreement, &swap.funding, alice.bitcoin(), &[0xaa; 32]).unwrap();
    let funding = swap.funding.clone();
    let entry_id = ENTRY;
    let reason = AbortReason::Conflict;
    vec![
        Body::BtcFunded {
            funding,
            vout,
            template,
            pre_signature,
        },
        Body::NomFunded { entry_id },
        Body::Accept {},
        Body::LongFunded {
            entry_id,
            pre_signature,
        },
        Body::ShortFunded {
            entry_id,
            pre_signature,
        },
        Body::Abort { reason },
    ]
}

/// Change some of `bytes`, or all of them.
fn garble(bytes: &mut [u8], rng: &mut Rng) {
    match pick(rng, 4) {
        0 => bytes.fill(0),
        1 => bytes.fill(0xff),
        _ => {
            for _ in 0..=pick(rng, 3) {
                if let Some(byte) = bytes.get_mut(pick(rng, bytes.len().max(1))) {
                    *byte = rng.next() as u8;
                }
            }
        }
    }
}

/// The same for bytes of any length.
fn garble_all(bytes: &mut Vec<u8>, rng: &mut Rng) {
    match pick(rng, 4) {
        0 => bytes.truncate(pick(rng, bytes.len().max(1))),
        1 => bytes.extend(rng.next().to_le_bytes()),
        _ => garble(bytes, rng),
    }
}

/// `body` with something else in one of its fields, or as it is now and
/// then. The peer can sign all of it.
pub(in crate::runtime::tests) fn nonsense(body: &Body, rng: &mut Rng) -> Body {
    let mut body = body.clone();
    match &mut body {
        _ if rng.one_in(8) => {}
        Body::BtcFunded {
            funding,
            vout,
            template,
            pre_signature,
        } => match pick(rng, 4) {
            0 => garble_all(funding, rng),
            1 => garble_all(template, rng),
            2 => *vout = [0, 1, 7, u32::MAX][pick(rng, 4)],
            _ => garble(pre_signature, rng),
        },
        Body::LongFunded {
            entry_id,
            pre_signature,
        }
        | Body::ShortFunded {
            entry_id,
            pre_signature,
        } => match rng.one_in(2) {
            true => garble(entry_id, rng),
            false => garble(pre_signature, rng),
        },
        Body::NomFunded { entry_id } => garble(entry_id, rng),
        Body::Offer { .. } | Body::Accept {} | Body::Abort { .. } => {}
    }
    body
}

/// The peer signs whatever it likes: each message of the swap and those of the
/// other profile, with something else in them, and now and then a file that is
/// no message. No panic follows, nor an error that ends the program. A peer
/// could otherwise stop a party at the time that suits it, and again at each
/// start.
#[test]
fn signed_nonsense_does_not_stop_a_party() {
    for (name, state) in STATES {
        for seed in 1..=runs() {
            let swap = Swap::new(bitcoin_agreement());
            let (role, at) = state(&swap);
            swap.node.lock().unwrap().now = at as u64;
            let peer = Keystore::open(&swap.folders[role.peer() as usize]).unwrap();
            let terms = Terms::V1b(swap.agreement.clone());
            let mut party = swap.start_at(role, at).unwrap();
            let mut mail = Mailbox::open(swap.mail(), role.peer()).unwrap();
            let mut rng = Rng::new(seed);
            let bodies = messages(&swap);
            // After the numbers of real messages.
            let mut sequence = 1_000;
            for second in 0..4 {
                // In an order of its own each time. An Abort can end it all.
                for _ in 0..6 {
                    let body = &bodies[pick(&mut rng, bodies.len())];
                    if matches!(body, Body::Abort { .. }) && !rng.one_in(8) {
                        continue;
                    }
                    let envelope = Envelope::seal(
                        peer.identity(),
                        &terms,
                        role.peer(),
                        sequence,
                        nonsense(body, &mut rng),
                    )
                    .unwrap();
                    mail.send(&envelope).unwrap();
                    sequence += 1;
                    if rng.one_in(4) {
                        let mut damage = Damage::new(rng.next(), 1);
                        let bytes = damage.of(&serde_json::to_value(&envelope).unwrap());
                        let inbox = format!("to-{role:?}").to_lowercase();
                        let file = format!("no-message-{sequence}.json");
                        std::fs::write(swap.mail().join(inbox).join(file), bytes).unwrap();
                    }
                }
                swap.node.lock().unwrap().now = (at + second) as u64;
                let context = format!("{name}, seed {seed}, round {second}");
                survives(&mut party, at + second, &context);
            }
            swap.end();
        }
    }
}
