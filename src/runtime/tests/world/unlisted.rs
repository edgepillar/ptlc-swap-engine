//! A party whose node cannot list what waits for its account, in the world.

use super::{
    trial::{MINUTE, SETTLED, ended},
    *,
};

const NOTE: &str = "the NoM node cannot list what waits for this account.";

/// A quiet swap in which the node of `role` lists nothing.
fn unlisted(v1b: bool, role: Role) -> Run {
    let run = match v1b {
        true => v1b::quiet(1),
        false => v1a::quiet(2, 2_000),
    };
    run.world.borrow_mut().lists_nothing = Some(role);
    run
}

/// How long after its session `run` ended for `role`.
fn stays(run: &mut Run, role: Role) -> i64 {
    let world = Rc::clone(&run.world);
    let index = role as usize;
    let done = |run: &Run| {
        let process = &run.processes[index];
        let runtime = process.runtime.as_ref();
        process.finished.is_some() || runtime.is_some_and(|run| run.session().summary().done)
    };
    assert!(run.until(done));
    let since = world.borrow().now();
    run.go();
    assert_eq!(ended(run, role), SETTLED);
    run.processes[index].finished_at - since
}

/// It has its payout, and ends ten minutes later all the same. Someone else can
/// have unlocked an entry for it, so it reads where to look.
#[test]
fn a_node_that_lists_nothing_keeps_no_party_for_good() {
    for (v1b, role) in [
        (false, Role::Alice),
        (false, Role::Bob),
        (true, Role::Alice),
    ] {
        let mut run = unlisted(v1b, role);
        let stayed = stays(&mut run, role);
        assert!(
            (10 * MINUTE..12 * MINUTE).contains(&stayed),
            "{role:?} {stayed}"
        );
        assert!(run.noted(role, NOTE), "{v1b} {role:?}");
        assert!(!run.noted(role.peer(), NOTE), "{v1b} {role:?}");
        let account = run.world.borrow_mut().party(role).account;
        let world = run.world.borrow();
        assert_eq!(world.nom.longest().ledger.waiting_for(&account), 0);
    }
}

/// Once the node lists it again, the party ends at once, and reads nothing.
#[test]
fn a_node_that_lists_again_ends_the_wait() {
    let mut run = unlisted(false, Role::Alice);
    let world = Rc::clone(&run.world);
    let done = |run: &Run| {
        let runtime = run.processes[0].runtime.as_ref();
        runtime.is_some_and(|run| run.session().summary().done)
    };
    assert!(run.until(done));
    let since = world.borrow().now();
    assert!(run.until(|_| world.borrow().now() > since + 5 * MINUTE));
    world.borrow_mut().lists_nothing = None;
    run.go();
    assert_eq!(ended(&run, Role::Alice), SETTLED);
    assert!(run.processes[0].finished_at < since + 6 * MINUTE);
    assert!(!run.noted(Role::Alice, NOTE));
}
