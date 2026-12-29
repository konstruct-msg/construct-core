//! The cases of task 340. One process is one case and prints one JSON line, so nothing of one case
//! is in the memory or the timing of another.
//!
//!   ops   <leaves> <cold|warm>            every operation in one group
//!   store <groups> <leaves> <packages>    what one device keeps, and what one message rewrites

use std::time::Instant;

use serde_json::{Value, json};

use crate::engine::{Answer, Engine, Records};

/// A text message with its KNST envelope, padded.
const TEXT: [u8; 256] = [0x5a; 256];

pub fn main<E: Engine>(name: &str) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n = |i: usize| args[i].parse::<usize>().expect("a number");
    let mut out = match args.first().map(String::as_str) {
        Some("ops") => ops::<E>(n(1), args[2] == "warm"),
        Some("store") => store::<E>(n(1), n(2), n(3)),
        _ => panic!("ops <leaves> <cold|warm> | store <groups> <leaves> <packages>"),
    };
    out["engine"] = json!(name);
    out["case"] = json!(args.join(" "));
    println!("{out}");
}

// ── Measuring ──────────────────────────────────────────────────────────────

/// Runs `op` over fresh inputs: 7 times, then until 0.8 s have gone with the making of inputs, at
/// most 200. `make` is outside the clock.
fn time<I, O>(mut make: impl FnMut() -> I, mut op: impl FnMut(&mut I) -> O) -> Value {
    if cfg!(feature = "count-alloc") {
        let mut input = make();
        return alloc::measure(|| op(&mut input));
    }
    let begun = Instant::now();
    let mut spent = Vec::new();
    while spent.len() < 7 || (begun.elapsed().as_secs_f64() < 0.8 && spent.len() < 200) {
        let mut input = make();
        let start = Instant::now();
        let output = std::hint::black_box(op(&mut input));
        spent.push(start.elapsed().as_secs_f64());
        drop(output);
    }
    spent.sort_by(f64::total_cmp);
    let us = |q: f64| (spent[((spent.len() - 1) as f64 * q).round() as usize] * 1e7).round() / 10.0;
    json!({"us": us(0.5), "p95_us": us(0.95), "n": spent.len()})
}

/// The records an operation wrote: what a store kept by record would put on disk.
fn written(before: &Records, after: &Records) -> Value {
    let (mut bytes, mut compact, mut count, mut by_label) =
        (0, 0, 0, std::collections::BTreeMap::<String, usize>::new());
    for (key, value) in after {
        if before.get(key) != Some(value) {
            count += 1;
            bytes += key.len() + value.len();
            compact += key.len() + binary_size(value);
            *by_label.entry(label(key)).or_default() += value.len();
        }
    }
    let deleted = before.keys().filter(|k| !after.contains_key(*k)).count();
    json!({"records": count, "deleted": deleted, "bytes": bytes, "binary_bytes": compact, "by_label": by_label})
}

/// openmls keys a record `<Label><json of the id><version>`.
fn label(key: &[u8]) -> String {
    key.iter()
        .take_while(|b| b.is_ascii_alphabetic())
        .map(|&b| b as char)
        .collect()
}

fn total(records: &Records) -> Value {
    let mut by_label = std::collections::BTreeMap::<String, (usize, usize)>::new();
    for (k, v) in records {
        let e = by_label.entry(label(k)).or_default();
        e.0 += 1;
        e.1 += v.len();
    }
    json!({
        "records": records.len(),
        "bytes": records.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>(),
        "binary_bytes": records.iter().map(|(k, v)| k.len() + binary_size(v)).sum::<usize>(),
        "by_label": by_label,
    })
}

/// openmls writes its values as JSON, bytes as arrays of numbers. What the same value takes with
/// bytes as bytes and field names kept: an estimate, a real codec is chosen later.
fn binary_size(value: &[u8]) -> usize {
    fn size(v: &Value) -> usize {
        match v {
            Value::Null | Value::Bool(_) => 1,
            Value::Number(n) => match n.as_u64() {
                Some(0..=127) => 1,
                Some(128..=0xffff) => 3,
                _ => 9,
            },
            Value::String(s) => 2 + s.len(),
            Value::Array(a)
                if !a.is_empty() && a.iter().all(|x| x.as_u64().is_some_and(|b| b < 256)) =>
            {
                3 + a.len()
            }
            Value::Array(a) => 3 + a.iter().map(size).sum::<usize>(),
            Value::Object(o) => 3 + o.iter().map(|(k, v)| 1 + k.len() + size(v)).sum::<usize>(),
        }
    }
    serde_json::from_slice(value).map_or(value.len(), |v| size(&v))
}

// ── A group ────────────────────────────────────────────────────────────────

struct Scene<E> {
    id: Vec<u8>,
    admin: E,
    me: E,
    /// Other members with their state, for sending.
    others: Vec<E>,
}

/// Preparation only: nothing is measured while these threads run.
fn everybody<E: Engine>(members: &mut [&mut E], step: impl Fn(&mut E) + Sync) {
    let part = members.len().div_ceil(6).max(1);
    std::thread::scope(|threads| {
        for members in members.chunks_mut(part) {
            let step = &step;
            threads.spawn(move || members.iter_mut().for_each(|m| step(m)));
        }
    });
}

/// `leaves` devices, added by the admin in one commit. `warm`: every fourth has since committed, so
/// the tree has keys in its upper nodes; `cold`: nobody but the admin has, which is what the core
/// gives today, having no call to renew one's own leaf.
fn scene<E: Engine>(leaves: usize, warm: bool, others: usize) -> Option<Scene<E>> {
    let mut admin = E::new();
    let id = admin.create();
    let mut members: Vec<E> = (1..leaves).map(|_| E::new()).collect();
    let answers: Vec<Answer> = members.iter().map(|m| m.answer(&id)).collect();
    let (_, welcome) = admin.add(&id, &answers);
    admin.confirm(&id);

    let mut me = members.remove(leaves / 2);
    me.join(&welcome);
    let step = (members.len() / others.max(1)).max(1);
    let mut committers = Vec::new();
    let mut listeners = Vec::new();
    for (n, member) in members.into_iter().enumerate() {
        let speaks = n.is_multiple_of(step) && n / step < others;
        if warm && n.is_multiple_of(4) {
            committers.push((speaks, member));
        } else if speaks {
            listeners.push(member);
        }
    }
    let mut waiting: Vec<&mut E> = committers.iter_mut().map(|(_, m)| m).collect();
    waiting.extend(listeners.iter_mut());
    everybody(&mut waiting, |m| {
        m.join(&welcome);
    });
    for committer in 0..committers.len() {
        let commit = committers[committer].1.update(&id)?;
        committers[committer].1.confirm(&id);
        let mut rest: Vec<&mut E> = committers
            .iter_mut()
            .enumerate()
            .filter(|(n, (speaks, _))| *n > committer || (*n < committer && *speaks))
            .map(|(_, (_, m))| m)
            .collect();
        rest.extend(listeners.iter_mut());
        rest.extend([&mut admin, &mut me]);
        everybody(&mut rest, |m| m.process(&id, &commit));
    }
    let mut others: Vec<E> = committers
        .into_iter()
        .filter_map(|(speaks, m)| speaks.then_some(m))
        .collect();
    others.extend(listeners);
    assert_eq!(admin.members(&id), leaves);
    assert_eq!(me.members(&id), leaves);
    Some(Scene {
        id,
        admin,
        me,
        others,
    })
}

fn ops<E: Engine>(leaves: usize, warm: bool) -> Value {
    let Some(Scene {
        id,
        admin,
        me,
        mut others,
    }) = scene::<E>(leaves, warm, 8)
    else {
        return json!({"unavailable": "this engine cannot renew its own leaf"});
    };
    let mut out = json!({});
    let mut wire = json!({});
    let mut writes = json!({});

    let my_blob = me.export();
    let admin_blob = admin.export();
    let restarted = |of: &E, blob: &[u8]| {
        let mut e = of.import(blob);
        e.members(&id);
        e
    };
    out["state"] = total(&me.records());
    out["blob"] = json!(my_blob.len());

    // Storage.
    out["export"] = time(|| (), |_| me.export());
    out["import"] = time(|| (), |_| me.import(&my_blob));
    out["load_group"] = time(|| me.import(&my_blob), |e| e.members(&id));

    // Messages.
    {
        let mut e = restarted(&me, &my_blob);
        let before = e.records();
        wire["message"] = json!(e.encrypt(&id, &TEXT).len());
        writes["send"] = written(&before, &e.records());
        out["send"] = time(|| (), |_| e.encrypt(&id, &TEXT));

        // The first from somebody in this epoch opens their ratchet; the next only turns it.
        let first = others[0].encrypt(&id, &TEXT);
        out["receive_first"] = time(|| restarted(&me, &my_blob), |e| e.decrypt(&id, &first));
        let mut e = restarted(&me, &my_blob);
        assert_eq!(e.decrypt(&id, &first), TEXT);
        writes["receive_first"] = {
            let before = me.import(&my_blob).records();
            written(&before, &e.records())
        };
        let before = e.records();
        let second = others[0].encrypt(&id, &TEXT);
        e.decrypt(&id, &second);
        writes["receive"] = written(&before, &e.records());
        out["receive"] = time(|| others[0].encrypt(&id, &TEXT), |m| e.decrypt(&id, m));

        // A chat where several people speak.
        for other in &mut others[1..] {
            let m = other.encrypt(&id, &TEXT);
            e.decrypt(&id, &m);
        }
        let before = e.records();
        let m = others[1].encrypt(&id, &TEXT);
        e.decrypt(&id, &m);
        writes["receive_after_8_spoke"] = written(&before, &e.records());
    }

    // Messages of one sender that never came: the next one winds the ratchet on. After 1000 openmls
    // refuses it (`maximum_forward_distance`), and everything of theirs until the next epoch.
    for lost in [100, 900] {
        let mut sender = restarted(&others[2], &others[2].export());
        for _ in 0..lost {
            sender.encrypt(&id, &TEXT);
        }
        let next = sender.encrypt(&id, &TEXT);
        out[format!("receive_after_{lost}_lost")] =
            time(|| restarted(&me, &my_blob), |e| e.decrypt(&id, &next));
    }

    // Commits. One device joins; three join at once, as one person's phone, tablet and Mac.
    for joining in [1, 3] {
        let newcomers: Vec<E> = (0..joining).map(|_| E::new()).collect();
        let answers: Vec<Answer> = newcomers.iter().map(|m| m.answer(&id)).collect();
        let name = |what: &str| format!("add{joining}_{what}");
        let mut a = restarted(&admin, &admin_blob);
        let before = a.records();
        let (commit, welcome) = a.add(&id, &answers);
        wire[name("commit")] = json!(commit.len());
        wire[name("welcome")] = json!(welcome.len());
        wire["key_package"] = json!(answers[0].key_package.len());
        a.confirm(&id);
        writes[name("admin")] = written(&before, &a.records());
        out[name("make")] = time(|| restarted(&admin, &admin_blob), |a| a.add(&id, &answers));
        out[name("confirm")] = time(
            || {
                let mut a = restarted(&admin, &admin_blob);
                a.add(&id, &answers);
                a
            },
            |a| a.confirm(&id),
        );
        out[name("apply")] = time(|| restarted(&me, &my_blob), |e| e.process(&id, &commit));
        let mut e = restarted(&me, &my_blob);
        let before = e.records();
        e.process(&id, &commit);
        writes[name("apply")] = written(&before, &e.records());
        let theirs = newcomers[0].export();
        out[name("join")] = time(|| newcomers[0].import(&theirs), |n| n.join(&welcome));
    }

    let commit = restarted(&admin, &admin_blob).remove(&id, 1);
    wire["remove_commit"] = json!(commit.len());
    out["remove_make"] = time(|| restarted(&admin, &admin_blob), |a| a.remove(&id, 1));
    out["remove_apply"] = time(|| restarted(&me, &my_blob), |e| e.process(&id, &commit));

    let sender = &others[0];
    let sender_blob = sender.export();
    if let Some(commit) = restarted(sender, &sender_blob).update(&id) {
        wire["update_commit"] = json!(commit.len());
        out["update_make"] = time(|| restarted(sender, &sender_blob), |s| s.update(&id));
        out["update_apply"] = time(|| restarted(&me, &my_blob), |e| e.process(&id, &commit));
    }

    json!({"ops": out, "wire": wire, "writes": writes})
}

/// `groups` groups of `leaves`, `packages` published KeyPackages nobody has used yet.
fn store<E: Engine>(groups: usize, leaves: usize, packages: usize) -> Value {
    let mut admin = E::new();
    let mut me = E::new();
    let peers: Vec<E> = (0..leaves - 2).map(|_| E::new()).collect();
    let mut last = Vec::new();
    for _ in 0..groups {
        last = admin.create();
        let mut answers = vec![me.answer(&last)];
        answers.extend(peers.iter().map(|p| p.answer(&last)));
        let (_, welcome) = admin.add(&last, &answers);
        admin.confirm(&last);
        me.join(&welcome);
    }
    for _ in 0..packages {
        me.spare_key_package();
    }
    let blob = me.export();
    let state = total(&me.records());
    let first = admin.encrypt(&last, &TEXT);
    me.decrypt(&last, &first);
    let before = me.records();
    let message = admin.encrypt(&last, &TEXT);
    me.decrypt(&last, &message);
    let one_message = written(&before, &me.records());
    // What a client does for every message today: decrypt, then the whole store out.
    let mut e = me.import(&me.export());
    e.members(&last);
    json!({
        "state": state,
        "blob": blob.len(),
        "message_writes": one_message,
        "receive": time(|| admin.encrypt(&last, &TEXT), |m| e.decrypt(&last, m)),
        "export": time(|| (), |_| me.export()),
        "import": time(|| (), |_| me.import(&blob)),
    })
}

// ── Allocations, a run of their own ────────────────────────────────────────

#[cfg(not(feature = "count-alloc"))]
mod alloc {
    pub fn measure<O>(_: impl FnOnce() -> O) -> serde_json::Value {
        unreachable!()
    }
}

#[cfg(feature = "count-alloc")]
mod alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    struct Counting;
    #[global_allocator]
    static COUNTING: Counting = Counting;
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static BYTES: AtomicUsize = AtomicUsize::new(0);

    fn took(size: usize) {
        PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
        COUNT.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
    }

    // SAFETY: every call goes to System with the caller's own pointer and layout.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            took(layout.size());
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            LIVE.fetch_sub(layout.size(), Relaxed);
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            LIVE.fetch_sub(layout.size(), Relaxed);
            took(size);
            unsafe { System.realloc(ptr, layout, size) }
        }
    }

    pub fn measure<O>(op: impl FnOnce() -> O) -> serde_json::Value {
        let base = LIVE.load(Relaxed);
        PEAK.store(base, Relaxed);
        COUNT.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let output = std::hint::black_box(op());
        let (count, bytes) = (COUNT.load(Relaxed), BYTES.load(Relaxed));
        let kept = LIVE.load(Relaxed) as i64 - base as i64;
        let peak = PEAK.load(Relaxed) - base;
        drop(output);
        serde_json::json!({"allocs": count, "alloc_bytes": bytes, "peak": peak, "kept": kept})
    }
}
