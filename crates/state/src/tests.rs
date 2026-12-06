use super::*;
use planarian_fake::{Health, MemStore, fixtures, gym_world};
use planarian_schema::*;

fn rig() -> (planarian_fake::Fake, Assembler) {
    let fake = gym_world(MemStore::new(1 << 20));
    let manifest = Manifest { units: fixtures::gym_units(), user_units: fixtures::gym_user_units() };
    (fake, Assembler::new(manifest, fixtures::canonical()))
}

fn tick(fake: &planarian_fake::Fake, a: &mut Assembler) -> (SystemState, UnitDefs) {
    fake.advance(TICK);
    let s = a.observe(fake, &Context { known_good: GenerationId(1), ..Default::default() });
    (s, a.defs())
}

#[test]
fn healthy_machine_is_running_and_idle_greeter_not_expected() {
    let (fake, mut a) = rig();
    let (s, defs) = tick(&fake, &mut a);
    for (id, def) in &defs {
        let st = s.status(id, &defs);
        if id.name == "graphical-session" {
            assert_eq!(st, UnitStatus::NotExpected, "nobody logged in");
        } else if def.desired.status == DesiredStatus::Bound {
            assert_eq!(st, UnitStatus::Bound, "{id}");
        } else {
            assert_eq!(st, UnitStatus::Running, "{id}");
        }
    }
    // sshd got its canonical probe from the core package, not the manifest.
    let sshd = &defs[&UnitId::service("sshd")];
    assert!(sshd.probes.iter().any(|p| p.id.0 == "sshd-tcp" && p.origin == ProbeOrigin::Canonical));
}

#[test]
fn manifest_cannot_redefine_a_canonical_probe() {
    let mut units = fixtures::gym_units();
    let sshd = units.get_mut(&UnitId::service("sshd")).unwrap();
    let mut weak = fixtures::canonical()["sshd"][0].clone();
    weak.timeout = Millis::secs(600);
    weak.role = ProbeRole::Diagnostic;
    sshd.probes.push(weak);
    let a = Assembler::new(Manifest { units, user_units: vec![] }, fixtures::canonical());
    let p = &a.defs()[&UnitId::service("sshd")].probes;
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].timeout, Millis::secs(10));
    assert_eq!(p[0].role, ProbeRole::Readiness);
}

#[test]
fn user_units_follow_sessions_and_desktop_deadline() {
    let (fake, mut a) = rig();
    let created = fake.w().now;
    fake.w().sessions.push(SessionInfo {
        id: "c1".into(),
        uid: 1000,
        class: "user".into(),
        seat: Some("seat0".into()),
        remote: false,
        active: true,
        idle: false,
        created,
    });
    // The compositor never reaches graphical-session.target.
    let (s, defs) = tick(&fake, &mut a);
    let pw: UnitId = "service@1000:pipewire".parse().unwrap();
    assert!(defs.contains_key(&pw), "instantiated for alice's session");
    let gs: UnitId = "target@1000/c1:graphical-session".parse().unwrap();
    assert!(!defs.contains_key(&UnitId::target("graphical-session")), "one instance per session");
    assert_eq!(s.status(&gs, &defs), UnitStatus::Transitioning, "within 60 s");
    for _ in 0..13 {
        tick(&fake, &mut a);
    }
    let (s, defs) = tick(&fake, &mut a);
    assert_eq!(s.status(&gs, &defs), UnitStatus::Stopped, "deadline missed → divergent");
    // It comes up: Running.
    let target = UnitId {
        kind: UnitKind::Target,
        name: "graphical-session".into(),
        scope: Scope::User { uid: 1000, session: None },
    };
    fake.w().units.insert(target, planarian_fake::UnitSim::active(created));
    let (s, defs) = tick(&fake, &mut a);
    assert_eq!(s.status(&gs, &defs), UnitStatus::Running);
    // A greeter session never counts.
    fake.w().sessions = vec![SessionInfo {
        id: "g".into(),
        uid: 990,
        class: "greeter".into(),
        seat: Some("seat0".into()),
        remote: false,
        active: true,
        idle: false,
        created,
    }];
    let (s, defs) = tick(&fake, &mut a);
    assert_eq!(s.status(&gs, &defs), UnitStatus::NotExpected);
    assert!(!defs.contains_key(&pw));
}

#[test]
fn probe_timeout_is_unknown_and_503_is_degraded() {
    let (fake, mut a) = rig();
    let web = UnitId::service("gym-web");
    fake.w().units.get_mut(&web).unwrap().health = Health::Delay(Millis::secs(15));
    let (s, defs) = tick(&fake, &mut a);
    assert_eq!(s.status(&web, &defs), UnitStatus::Unknown);
    fake.w().units.get_mut(&web).unwrap().health = Health::Http503;
    let (s, defs) = tick(&fake, &mut a);
    assert_eq!(s.status(&web, &defs), UnitStatus::Degraded(vec![ProbeId("gym-web-http".into())]));
}

#[test]
fn storage_and_devices() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a); // the driver is seen bound once
    fake.w().fs.insert("/nix".into(), (1_000_000_000, 100_000_000_000));
    fake.w().devices.insert(UnitId::device("snd-hda0"), None);
    let (s, defs) = tick(&fake, &mut a);
    assert!(matches!(s.status(&UnitId::device("fs-nix"), &defs), UnitStatus::Degraded(_)));
    assert_eq!(s.status(&UnitId::device("snd-hda0"), &defs), UnitStatus::Detected);
    assert_eq!(a.known_drivers[&UnitId::device("snd-hda0")].name, "snd_hda_intel", "remembered");
}

#[test]
fn unknown_session_creation_time_counts_from_first_sight() {
    let (fake, mut a) = rig();
    fake.w().sessions.push(SessionInfo {
        id: "c9".into(),
        uid: 1000,
        class: "user".into(),
        seat: Some("seat0".into()),
        remote: false,
        active: true,
        idle: false,
        created: Timestamp(0),
    });
    let (s, defs) = tick(&fake, &mut a);
    let gs: UnitId = "target@1000/c9:graphical-session".parse().unwrap();
    assert_eq!(s.status(&gs, &defs), UnitStatus::Transitioning, "a fresh 60 s, not a deadline missed since 1970");
}

/// session-second-compositor-fails, at the state level: two graphical
/// sessions of one uid; the compositor in the second never runs. Only the
/// second session's instance diverges, though the user's target is reached.
#[test]
fn second_session_of_one_uid_is_judged_on_its_own() {
    let (fake, mut a) = rig();
    let created = fake.w().now;
    for id in ["s1", "s2"] {
        fake.w().sessions.push(SessionInfo {
            id: id.into(),
            uid: 1000,
            class: "user".into(),
            seat: Some("seat0".into()),
            remote: false,
            active: id == "s2",
            idle: false,
            created,
        });
    }
    fake.w().compositors.insert("s1".into(), true);
    fake.w().compositors.insert("s2".into(), false);
    for _ in 0..14 {
        tick(&fake, &mut a);
    }
    let (s, defs) = tick(&fake, &mut a);
    let s1: UnitId = "target@1000/s1:graphical-session".parse().unwrap();
    let s2: UnitId = "target@1000/s2:graphical-session".parse().unwrap();
    assert_eq!(s.status(&s1, &defs), UnitStatus::Running);
    assert_eq!(s.status(&s2, &defs), UnitStatus::Stopped);
}

/// P10, §10: "`per` enforced by the cadence scheduler". A Measurement probe
/// on `EveryTick`, declared at one run per 30 s, runs on its cadence at most
/// once per 30 s, and the unit stays judged between runs. A run on request
/// (`request`) is not the cadence and is not held back.
#[test]
fn a_measurement_probe_runs_at_most_once_per_its_per() {
    let web = UnitId::service("gym-web");
    let http = ProbeId("gym-web-http".into());
    let per = Millis::secs(30);
    let mut units = fixtures::gym_units();
    for p in units.get_mut(&web).unwrap().probes.iter_mut().filter(|p| p.id == http) {
        p.side_effects = SideEffects::Measurement { bytes_max: 4096, per };
    }
    let fake = gym_world(MemStore::new(1 << 20));
    let mut a = Assembler::new(Manifest { units, user_units: fixtures::gym_user_units() }, fixtures::canonical());
    let ran_at = |s: &SystemState| s.units[&web].1.iter().find(|e| e.probe == http).map(|e| e.at).unwrap();

    // On its cadence alone.
    let mut runs = vec![ran_at(&tick(&fake, &mut a).0)];
    for n in 0..17 {
        let (s, defs) = tick(&fake, &mut a);
        assert_eq!(s.status(&web, &defs), UnitStatus::Running, "fresh between runs (tick {n})");
        if ran_at(&s) != *runs.last().unwrap() {
            runs.push(ran_at(&s));
        }
    }
    assert!(runs.len() >= 3, "it still runs at its rate: {runs:?}");
    for w in runs.windows(2) {
        assert!(w[1].0 - w[0].0 >= per.0, "two cadence runs {} ms apart: {runs:?}", w[1].0 - w[0].0);
    }
    // The daemon's own re-observe of a diagnostic incident is nobody's
    // request: right after a cadence run it leaves the Measurement probe on
    // its cadence (no run inside `per`).
    while ran_at(&tick(&fake, &mut a).0) != fake.w().now {}
    let last = fake.w().now;
    a.reobserve(&web, fake.w().now);
    let s = tick(&fake, &mut a).0;
    assert_eq!(ran_at(&s), last, "an internal re-observe ran a Measurement probe inside its per");
    // On request, right after a cadence run: it runs on the next tick, well
    // inside the window.
    while ran_at(&tick(&fake, &mut a).0) != fake.w().now {}
    let last = fake.w().now;
    a.request(&web, &http);
    let s = tick(&fake, &mut a).0;
    assert_eq!(ran_at(&s), fake.w().now, "a requested run was held back");
    assert!(ran_at(&s).0 - last.0 < per.0);
}

/// Property test for the cadence scheduler's Measurement rate (catch-up
/// coverage, `docs/regression-ledger.md` C16). P10 (#18): a Measurement
/// probe's `per` was read nowhere, so it could run on every tick. Stated
/// whole: for any `per`, any cadence, and requests or re-observes on any
/// ticks, a run nobody asked for comes at least `per` after the one before
/// it and no later than its interval and a tick, and a run asked for comes
/// on the next tick (§10 binds `per` to the cadence only).
/// `PROPTEST_CASES` goes deeper.
mod rate_props {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::Config;

    fn config() -> Config {
        let cases = std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(64);
        Config { cases, failure_persistence: None, ..Config::default() }
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn a_measurement_runs_at_its_rate_unless_asked(
            per_s in 1..90u64,
            every_s in prop_oneof![Just(None), (1..40u64).prop_map(Some)],
            asks in proptest::collection::vec(prop_oneof![8 => Just(0u8), 1 => Just(1), 3 => Just(2)], 40..80),
        ) {
            let web = UnitId::service("gym-web");
            let http = ProbeId("gym-web-http".into());
            let per = Millis::secs(per_s);
            let mut units = fixtures::gym_units();
            let mut base = TICK;
            for p in units.get_mut(&web).unwrap().probes.iter_mut().filter(|p| p.id == http) {
                p.side_effects = SideEffects::Measurement { bytes_max: 4096, per };
                if let Some(e) = every_s {
                    p.cadence = Cadence::Every(Millis::secs(e));
                    base = Millis::secs(e);
                }
                prop_assume!(p.cost != ProbeCost::WakesHardware);
            }
            let interval = base.0.max(per.0);
            let fake = gym_world(MemStore::new(1 << 20));
            let mut a = Assembler::new(Manifest { units, user_units: fixtures::gym_user_units() }, fixtures::canonical());
            let ran_at = |s: &SystemState| s.units[&web].1.iter().find(|e| e.probe == http).map(|e| e.at);
            let mut last = ran_at(&tick(&fake, &mut a).0).expect("it runs at start");
            for ask in asks {
                let ask_now = fake.w().now;
                match ask {
                    1 => a.request(&web, &http),
                    // The daemon's own re-observe: never a run nobody asked
                    // for inside `per` (the cadence checks below hold), and
                    // a run at once when `per` has passed since the last.
                    2 => a.reobserve(&web, fake.w().now),
                    _ => {}
                }
                let s = tick(&fake, &mut a).0;
                let now = fake.w().now;
                let at = ran_at(&s).expect("evidence");
                let asked = ask_now.0 - last.0;
                if ask == 1 || (ask == 2 && asked >= per.0) {
                    prop_assert_eq!(at, now, "a run asked for (or a re-observe past its per) was held back");
                } else {
                    // Check the gap before updating `last`, including ticks on which the probe ran.
                    prop_assert!(now.0 - last.0 <= interval + TICK.0, "a cadence gap of {} ms exceeds interval {interval} ms plus a tick", now.0 - last.0);
                    if at == now {
                        prop_assert!(at.0 - last.0 >= per.0, "a cadence run {} ms after the last (per {} ms)", at.0 - last.0, per.0);
                    }
                }
                last = at;
            }
        }
    }
}

/// The daemon's own re-observe still re-runs what is not a Measurement: a
/// slow-cadence Readiness probe runs on the next tick (the diagnostic
/// incident's point), while a Measurement probe of the same unit stays on its
/// cadence.
#[test]
fn an_internal_reobserve_reruns_readiness_probes_but_not_measurements() {
    let web = UnitId::service("gym-web");
    let http = ProbeId("gym-web-http".into());
    let tcp = ProbeId("gym-web-tcp".into());
    let mut units = fixtures::gym_units();
    for p in units.get_mut(&web).unwrap().probes.iter_mut() {
        p.cadence = Cadence::Every(Millis::secs(120));
        p.side_effects = if p.id == http {
            SideEffects::Measurement { bytes_max: 4096, per: Millis::secs(30) }
        } else {
            SideEffects::None
        };
    }
    let fake = gym_world(MemStore::new(1 << 20));
    let mut a = Assembler::new(Manifest { units, user_units: fixtures::gym_user_units() }, fixtures::canonical());
    let at = |s: &SystemState, id: &ProbeId| s.units[&web].1.iter().find(|e| e.probe == *id).map(|e| e.at).unwrap();
    let first = tick(&fake, &mut a).0;
    let (h0, t0) = (at(&first, &http), at(&first, &tcp));
    let _ = tick(&fake, &mut a);
    a.reobserve(&web, fake.w().now);
    let s = tick(&fake, &mut a).0;
    assert_eq!(at(&s, &http), h0, "the Measurement probe was run by an internal re-observe");
    assert!(
        at(&s, &tcp) > t0,
        "the Readiness probe was not re-run: {:?} vs {:?} now {:?}",
        at(&s, &tcp),
        t0,
        fake.w().now
    );
}

/// A re-observe touches only the unit it is for (reviewer, #86): another
/// unit's probes stay on their cadence.
#[test]
fn an_internal_reobserve_touches_only_its_own_unit() {
    let web = UnitId::service("gym-web");
    let db = UnitId::service("gym-db");
    let mut units = fixtures::gym_units();
    for u in [&web, &db] {
        for p in units.get_mut(u).unwrap().probes.iter_mut() {
            p.cadence = Cadence::Every(Millis::secs(120));
            p.side_effects = SideEffects::None;
        }
    }
    let fake = gym_world(MemStore::new(1 << 20));
    let mut a = Assembler::new(Manifest { units, user_units: fixtures::gym_user_units() }, fixtures::canonical());
    let times = |s: &SystemState, u: &UnitId| s.units[u].1.iter().map(|e| e.at).collect::<Vec<_>>();
    let first = tick(&fake, &mut a).0;
    let _ = tick(&fake, &mut a);
    let (w0, d0) = (times(&first, &web), times(&first, &db));
    a.reobserve(&web, fake.w().now);
    let s = tick(&fake, &mut a).0;
    assert_ne!(times(&s, &web), w0, "its own unit was re-observed");
    assert_eq!(times(&s, &db), d0, "another unit's cadence was disturbed");
}

/// A Measurement probe whose `per` has passed runs on a re-observe, however
/// slow its cadence; one still inside `per` does not.
#[test]
fn a_reobserve_runs_a_measurement_probe_only_once_its_per_has_passed() {
    let web = UnitId::service("gym-web");
    let http = ProbeId("gym-web-http".into());
    let mut units = fixtures::gym_units();
    for p in units.get_mut(&web).unwrap().probes.iter_mut().filter(|p| p.id == http) {
        p.cadence = Cadence::Every(Millis::secs(600));
        p.side_effects = SideEffects::Measurement { bytes_max: 4096, per: Millis::secs(30) };
    }
    let fake = gym_world(MemStore::new(1 << 20));
    let mut a = Assembler::new(Manifest { units, user_units: fixtures::gym_user_units() }, fixtures::canonical());
    let at = |s: &SystemState| s.units[&web].1.iter().find(|e| e.probe == http).map(|e| e.at).unwrap();
    let ran = at(&tick(&fake, &mut a).0);
    // 10 s later (inside per): not run.
    for _ in 0..1 {
        tick(&fake, &mut a);
    }
    a.reobserve(&web, fake.w().now);
    assert_eq!(at(&tick(&fake, &mut a).0), ran, "ran inside its per");
    // 40 s after the run (per has passed, cadence has not): runs now.
    for _ in 0..4 {
        tick(&fake, &mut a);
    }
    a.reobserve(&web, fake.w().now);
    let s = tick(&fake, &mut a).0;
    assert_eq!(at(&s), fake.w().now, "a re-observe past per did not run it");
}

/// A tick asks systemd about the manifest's units in one command, not one each
/// (a process per unit per tick was the idle budget's, SPEC §21), and what it
/// finds is what asking each alone finds. A unit whose answer cannot be read is
/// Unknown for that unit alone, never guessed (rule 21).
#[test]
fn a_tick_asks_systemd_about_all_the_units_in_one_command() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    let alone = {
        let (s, defs) = tick(&fake, &mut a);
        defs.keys().map(|u| (u.clone(), s.units[u].0.clone())).collect::<std::collections::BTreeMap<_, _>>()
    };
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        w.observe_many_calls = 0;
        w.observe_counts.clear();
    }
    let (s, defs) = tick(&fake, &mut a);
    let (single, many, asked) = {
        let w = fake.w();
        (w.observe_single_calls, w.observe_many_calls, w.observe_counts.values().sum::<u64>())
    };
    assert_eq!(single, 0, "no unit is asked alone");
    assert_eq!(many, 1, "one command for the system units");
    assert!(asked >= 2, "and it covers several units: {asked}");
    for (u, o) in &alone {
        assert_eq!(&s.units[u].0, o, "{u}: batched reads what asking alone reads");
    }
    // One unit's answer cannot be read: Unknown for it, the others as before.
    let web = UnitId::service("gym-web");
    fake.w().observe_fails.insert(web.clone());
    let (s, _) = tick(&fake, &mut a);
    assert!(matches!(s.units[&web].0, Observed::Unknown { .. }), "{:?}", s.units[&web].0);
    for (u, o) in alone.iter().filter(|(u, _)| **u != web) {
        assert_eq!(&s.units[u].0, o, "{u} is unaffected");
    }
    assert!(defs.contains_key(&web));
}

/// A tick lists logind's sessions at most once (`loginctl list-sessions` is
/// a process each; `foreground` listed them again), and, since D27, not at
/// all while their fingerprint stands (fail closed: once a tick while it
/// cannot be read); the foreground check works on the sessions the tick has.
#[test]
fn a_tick_lists_the_sessions_once() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    fake.w().session_lists = 0;
    for _ in 0..5 {
        tick(&fake, &mut a);
    }
    assert_eq!(fake.w().session_lists, 0, "nothing changed: no listing");
    fake.w().session_dir_unreadable = true;
    for _ in 0..5 {
        tick(&fake, &mut a);
    }
    assert_eq!(fake.w().session_lists, 5, "fingerprint unreadable: one listing a tick");
    fake.w().session_dir_unreadable = false;
    // The foreground check still sees a live session's foreground work.
    fake.w().sessions.push(SessionInfo {
        id: "c1".into(),
        uid: 1000,
        class: "user".into(),
        seat: Some("seat0".into()),
        remote: false,
        active: true,
        idle: false,
        created: Timestamp(0),
    });
    fake.w().foreground.insert("c1".into());
    let (s, _) = tick(&fake, &mut a);
    assert!(s.conditions.contains(&Condition::Foreground { session: "c1".into() }), "{:?}", s.conditions);
}

/// One unit that makes the batched `systemctl show` fail (a name it cannot
/// handle, a hang) must not blind the manifest: each unit is asked alone that
/// tick, so only the offender stays Unknown; the next tick tries the batch
/// again. The fallback is bounded: a hung systemd costs the tick the budget,
/// not a timeout per unit.
#[test]
fn a_failing_batch_falls_back_to_asking_each_unit_alone() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    let (s0, defs) = tick(&fake, &mut a);
    let web = UnitId::service("gym-web");
    fake.w().batch_poison.insert(web.clone());
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        w.observe_many_calls = 0;
    }
    let (s, _) = tick(&fake, &mut a);
    assert!(matches!(s.units[&web].0, Observed::Unknown { .. }), "the offender is Unknown: {:?}", s.units[&web].0);
    for u in defs.keys().filter(|u| **u != web && u.scope == Scope::System && u.kind == UnitKind::Service) {
        assert_eq!(s.units[u].0, s0.units[u].0, "{u} keeps its real state");
    }
    let (single, many) = {
        let w = fake.w();
        (w.observe_single_calls, w.observe_many_calls)
    };
    assert_eq!(many, 1, "the batch is tried first");
    assert!(single >= 2, "then each unit alone: {single}");
    // The cause gone, the next tick is the one command again.
    fake.w().batch_poison.clear();
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        w.observe_many_calls = 0;
    }
    let (s, _) = tick(&fake, &mut a);
    let (single, many) = {
        let w = fake.w();
        (w.observe_single_calls, w.observe_many_calls)
    };
    assert_eq!((single, many), (0, 1), "back to one command");
    assert_eq!(s.units[&web].0, s0.units[&web].0);
}

#[test]
fn the_fallback_after_a_failing_batch_is_bounded() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    tick(&fake, &mut a);
    fake.w().batch_poison.insert(UnitId::service("gym-web"));
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        // Every systemd command takes 3 s (a hung systemd), as a timeout would.
        w.command_cost = Millis::secs(3);
    }
    let (s, defs) = tick(&fake, &mut a);
    let single = fake.w().observe_single_calls;
    let units = defs.keys().filter(|u| u.scope == Scope::System && u.kind == UnitKind::Service).count() as u64;
    assert!(units > 4);
    assert!(single <= 3, "asked alone only while the budget lasts: {single} of {units}");
    // The ones not reached are Unknown, never guessed.
    assert!(
        defs.keys()
            .filter(|u| u.scope == Scope::System && u.kind == UnitKind::Service)
            .any(|u| matches!(s.units[u].0, Observed::Unknown { .. })),
        "units not reached stay Unknown"
    );
}

/// A user manager's units are asked one at a time, and only they: the real
/// `observe_many` asks one by one for its whole list if any unit in it is not
/// a system unit, so the partition keeps the system units in one command
/// (the idle budget again, SPEC §21).
#[test]
fn a_user_unit_is_asked_alone_and_no_system_unit_is() {
    let (fake, mut a) = rig();
    fake.w().sessions.push(SessionInfo {
        id: "c1".into(),
        uid: 1000,
        class: "user".into(),
        seat: Some("seat0".into()),
        remote: false,
        active: true,
        idle: false,
        created: Timestamp(0),
    });
    tick(&fake, &mut a);
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        w.observe_many_calls = 0;
        w.observe_single_ids.clear();
    }
    let (_, defs) = tick(&fake, &mut a);
    let user: Vec<UnitId> = defs
        .keys()
        .filter(|u| matches!(u.scope, Scope::User { .. }) && u.name != "graphical-session")
        .cloned()
        .collect();
    assert!(!user.is_empty(), "the manifest has user units for the session: {:?}", defs.keys().collect::<Vec<_>>());
    let (many, single, ids) = {
        let w = fake.w();
        (w.observe_many_calls, w.observe_single_calls, w.observe_single_ids.clone())
    };
    assert_eq!(many, 1, "the system units are one command");
    assert!(single >= 1, "the user units are asked alone: {ids:?}");
    assert!(ids.iter().all(|u| matches!(u.scope, Scope::User { .. })), "a system unit was asked alone: {ids:?}");
    // The user units that are not session targets are each asked once (the
    // target is asked for its readiness as well, as before).
    for u in user.iter().filter(|u| u.kind == UnitKind::Service) {
        assert_eq!(ids.iter().filter(|x| *x == u).count(), 1, "{u} asked once: {ids:?}");
    }
}

/// The fallback's budget is spent when it is reached, not after: with each
/// command taking 2.5 s, exactly two units are asked alone (5 s used), not a
/// third.
#[test]
fn the_fallback_stops_when_its_budget_is_spent() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    tick(&fake, &mut a);
    fake.w().batch_poison.insert(UnitId::service("gym-web"));
    {
        let mut w = fake.w();
        w.observe_single_calls = 0;
        w.command_cost = Millis(2_500);
    }
    tick(&fake, &mut a);
    assert_eq!(fake.w().observe_single_calls, 2, "5 s of 2.5 s commands is the whole budget");
}

/// One system unit whose batch fails is not asked again alone: the single
/// command it would be asked is the one that just failed.
#[test]
fn a_single_failing_unit_is_not_asked_a_second_time() {
    let fake = gym_world(MemStore::new(1 << 20));
    let mut units = fixtures::gym_units();
    let web = UnitId::service("gym-web");
    units.retain(|u, _| *u == web);
    let mut a = Assembler::new(Manifest { units, user_units: vec![] }, fixtures::canonical());
    tick(&fake, &mut a);
    {
        let mut w = fake.w();
        w.batch_poison.insert(web.clone());
        w.observe_single_calls = 0;
        w.observe_many_calls = 0;
    }
    let (s, _) = tick(&fake, &mut a);
    assert!(matches!(s.units[&web].0, Observed::Unknown { .. }), "{:?}", s.units[&web].0);
    let (single, many) = {
        let w = fake.w();
        (w.observe_single_calls, w.observe_many_calls)
    };
    assert_eq!((single, many), (0, 1), "the one unit is asked once, in the batch");
}

fn session(id: &str, active: bool, idle: bool) -> SessionInfo {
    SessionInfo {
        id: id.into(),
        uid: 1000,
        class: "user".into(),
        seat: Some("seat0".into()),
        remote: false,
        active,
        idle,
        created: Timestamp(0),
    }
}

/// D27 (owner decision, Dec 6): what logind records in its session files is
/// in the state within a tick, as when it was read every tick: a session
/// that appears, one that becomes or stops being Active (logind's
/// `seat_set_active` rewrites both sessions' files), one that goes. Each
/// costs one read, and a tick with no change costs none.
#[test]
fn what_logind_records_of_a_session_is_seen_within_a_tick() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    let lists = |fake: &planarian_fake::Fake| fake.w().session_lists;
    let before = lists(&fake);
    fake.w().sessions.push(session("s1", false, false));
    tick(&fake, &mut a);
    assert_eq!(a.sessions.iter().map(|s| (s.id.as_str(), s.active)).collect::<Vec<_>>(), vec![("s1", false)]);
    fake.w().sessions[0].active = true;
    tick(&fake, &mut a);
    assert!(a.sessions[0].active, "became Active: seen within a tick");
    tick(&fake, &mut a);
    fake.w().sessions[0].active = false;
    tick(&fake, &mut a);
    assert!(!a.sessions[0].active, "lost Active: seen within a tick");
    fake.w().sessions.clear();
    tick(&fake, &mut a);
    assert!(a.sessions.is_empty(), "the session went: seen within a tick");
    assert_eq!(lists(&fake) - before, 4, "one read per change, none for the tick without one");
}

/// D27: IdleHint is not in logind's files, so the state's copy of it is read
/// again only by the forced refresh: within `SESSIONS_REFRESH_EVERY` (12
/// ticks), never later. (The activation window reads it itself, fresh.)
#[test]
fn idle_is_seen_by_the_forced_refresh_within_twelve_ticks() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    // A change logind records: this tick reads the sessions.
    fake.w().sessions.push(session("s1", true, false));
    let before = fake.w().session_lists;
    tick(&fake, &mut a);
    assert_eq!(fake.w().session_lists - before, 1, "precondition: the reading tick");
    // IdleHint, right after the read: seen by the forced refresh exactly
    // `SESSIONS_REFRESH_EVERY` (12 ticks) later, not a tick sooner or later
    // (prop-auditor, #124: `>` for `>=`, or a bound of 13, must fail).
    fake.w().sessions[0].idle = true;
    let mut seen = None;
    for t in 1..=14 {
        tick(&fake, &mut a);
        if a.sessions[0].idle {
            seen = Some(t);
            break;
        }
    }
    assert_eq!(SESSIONS_REFRESH_EVERY.0 / TICK.0, 12);
    assert_eq!(seen, Some(12), "idle first seen on the twelfth tick after the read");
}

/// The fingerprint is taken before the read, so a change that lands after
/// the read (or between the stat and the read) is read on the next tick;
/// taken after the read, it would already include the change and hide it
/// until the forced refresh (prop-auditor, #124).
#[test]
fn a_change_that_lands_during_the_read_is_read_on_the_next_tick() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    fake.w().sessions.push(session("s1", false, false));
    // The read sees s1 inactive; just after it, s1 becomes Active.
    fake.w().sessions_after_read = Some(vec![session("s1", true, false)]);
    tick(&fake, &mut a);
    assert!(!a.sessions[0].active, "precondition: the read came before the change");
    tick(&fake, &mut a);
    assert!(a.sessions[0].active, "the change is read on the next tick");
}

/// D27, fail closed: a failed read leaves no stale list and is tried again
/// on the next tick, whatever the fingerprint says.
#[test]
fn a_failed_session_read_is_tried_again_every_tick() {
    let (fake, mut a) = rig();
    fake.w().sessions.push(session("s1", true, false));
    tick(&fake, &mut a);
    assert_eq!(a.sessions.len(), 1);
    // The next due read fails (a change, and logind does not answer).
    fake.w().sessions_fail = true;
    fake.w().sessions[0].active = false;
    tick(&fake, &mut a);
    assert!(a.sessions.is_empty(), "a failed read is no sessions, as before (never the last list)");
    let before = fake.w().session_lists;
    tick(&fake, &mut a);
    tick(&fake, &mut a);
    assert_eq!(fake.w().session_lists - before, 2, "tried every tick while it fails");
    fake.w().sessions_fail = false;
    tick(&fake, &mut a);
    assert_eq!(a.sessions.len(), 1);
    let before = fake.w().session_lists;
    tick(&fake, &mut a);
    assert_eq!(fake.w().session_lists - before, 0, "read again: back to the fingerprint");
}

/// D27 fix 2b: units outside the manifest (`extra`) ride in the manifest's
/// one command, and their answers are kept for the caller, once.
#[test]
fn extra_units_ride_in_the_manifest_s_batch() {
    let (fake, mut a) = rig();
    tick(&fake, &mut a);
    let vpn = UnitId::service("some-vpn");
    {
        let mut w = fake.w();
        let now = w.now;
        w.units.insert(vpn.clone(), planarian_fake::UnitSim::active(now));
        w.observe_many_calls = 0;
    }
    a.extra = vec![vpn.clone()];
    tick(&fake, &mut a);
    assert_eq!(fake.w().observe_many_calls, 1, "one command for the manifest and the extra");
    let got = a.take_extra_answers().expect("answered");
    assert_eq!(got.get(&vpn).map(|x| x.observed.clone()), Some(Ok(Observed::Active)));
    assert!(a.take_extra_answers().is_none(), "taken once");
    // Answered but not taken, then a batch that fails as a whole: the old
    // answers are not handed out as this observation's.
    tick(&fake, &mut a);
    fake.w().batch_poison.insert(vpn.clone());
    tick(&fake, &mut a);
    assert!(a.take_extra_answers().is_none(), "a previous observation's answers were kept");
}

/// D27 fix 2b: an extra unit that makes the batch fail as a whole does not
/// blind the manifest: its units are asked again without the extras (one
/// more command), read as before, and the extras are left to the caller.
#[test]
fn an_extra_unit_that_fails_the_batch_does_not_blind_the_manifest() {
    let (fake, mut a) = rig();
    let (before, _) = tick(&fake, &mut a);
    let bad = UnitId::service("some-vpn");
    {
        let mut w = fake.w();
        w.batch_poison.insert(bad.clone());
        w.observe_many_calls = 0;
        w.observe_single_calls = 0;
    }
    a.extra = vec![bad];
    let (s, _) = tick(&fake, &mut a);
    assert_eq!(fake.w().observe_many_calls, 2, "the batch, then the manifest alone");
    assert_eq!(fake.w().observe_single_calls, 0, "no unit asked alone");
    assert!(a.take_extra_answers().is_none(), "the extras are the caller's to ask");
    for (u, (o, _)) in &before.units {
        assert_eq!(s.units.get(u).map(|x| &x.0), Some(o), "{u}: read as before");
    }
}

/// #124 review: a hung systemd (every command fails as a whole after its
/// timeout) costs a tick no more with the daemon's extra units in the batch
/// than without them (at 77b1485): the manifest's re-ask without the extras
/// is charged to `BATCH_FALLBACK_BUDGET`, so it replaces the one single call
/// that budget allowed, and does not add to it (D28: about 20 s).
#[test]
fn a_hung_systemd_costs_no_more_with_extra_units_in_the_batch() {
    let cost = |extras: bool| {
        let (fake, mut a) = rig();
        tick(&fake, &mut a);
        tick(&fake, &mut a);
        let vpn = UnitId::service("some-vpn");
        {
            let mut w = fake.w();
            let now = w.now;
            w.units.insert(vpn.clone(), planarian_fake::UnitSim::active(now));
            // A manifest unit fails the batch every time, and every command
            // takes the query timeout: systemd hung, as far as a tick sees.
            w.batch_poison.insert(UnitId::service("gym-web"));
            w.command_cost = Millis::secs(10);
        }
        a.extra = if extras { vec![vpn] } else { vec![] };
        let t0 = fake.w().now;
        tick(&fake, &mut a);
        fake.w().now.0 - t0.0 - TICK.0
    };
    let (without, with) = (cost(false), cost(true));
    assert_eq!(without, 20_000, "precondition: the batch and one single call (D28)");
    assert!(with <= without, "a hung systemd costs {with} ms with extras, {without} ms without");
}
