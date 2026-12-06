//! What the kernel attributed to whom, and what it means (§12d).

use crate::contract::{AHEAD_SECS, FRESH_SECS};
use planarian_schema::UnitId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Who made a change: a unit (its cgroup), or nobody the kernel could name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Owner {
    Unit(UnitId),
    Unattributed,
}

/// The kind of object a netlink message touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChangeKind {
    Interface,
    Route,
    Rule,
    Dns,
    Proxy,
    Firewall,
}

/// One attributed change: `object` names what was touched (an interface, a
/// route prefix, a rule, an nft table or chain), so a later removal of the
/// same object undoes it. `steers` is whether it currently steers traffic
/// (§12d: a default or all-covering route, a catch-all rule, DNS on the
/// unit's interface, the system proxy, a dropping or redirecting firewall
/// rule); an interface by itself steers nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub owner: Owner,
    pub kind: ChangeKind,
    pub object: String,
    /// The interface the object belongs to or routes out of, if any.
    pub iface: Option<String>,
    pub steers: bool,
    /// The object was deleted (a route or rule removed, an interface gone).
    pub removed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
}

/// A unit's footprint as the files carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Footprint {
    /// When it was last confirmed, in [`crate::CLOCK`] seconds.
    pub at: u64,
    pub protecting: bool,
    pub ifaces: BTreeSet<String>,
    pub endpoints: BTreeSet<Endpoint>,
    /// A lost event may have touched this unit.
    pub unattributed: bool,
    /// The unit's latest systemd InvocationID netwatch has seen (32
    /// lowercase hex), from its cgroup's `trusted.invocation_id`.
    #[serde(default)]
    pub invocation: Option<String>,
    /// That invocation's cgroup is gone and the ring was drained after:
    /// nothing it did is still to come (crate docs, "The hold's order").
    #[serde(default)]
    pub ended: bool,
    /// A new invocation's cgroup exists but its id is not read yet:
    /// `protecting unknown` (and `protecting` is true: fail closed).
    #[serde(default)]
    pub unknown: bool,
}

/// What netwatch knows of a unit's latest invocation, from its cgroup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Invocation {
    /// Its InvocationID, once read; `None` while systemd has not set it.
    pub id: Option<String>,
    /// Its cgroup is gone and the ring was drained after.
    pub ended: bool,
}

/// The watch's state, as `.watch` carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchState {
    /// All probes attached and events flowing, confirmed at this time.
    Attached { at: u64 },
    /// A probe failed to attach, or the watch was lost; why, on one line.
    Failed { reason: String },
    /// No `.watch`, or one this crate cannot read: not known to be healthy.
    Unknown,
}

/// Everything the hold needs, read back from the files (or scripted by the
/// fake): the watch, why `.unattributed` stands (empty: it is absent), and
/// the footprint of each network tool, keyed by its file name
/// ([`crate::file_name`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FootprintView {
    pub watch: WatchState,
    pub unattributed: Vec<String>,
    pub units: BTreeMap<String, Footprint>,
}

impl Default for FootprintView {
    fn default() -> Self {
        FootprintView { watch: WatchState::Unknown, unattributed: vec![], units: BTreeMap::new() }
    }
}

/// Fresh: at most [`FRESH_SECS`] old and at most [`AHEAD_SECS`] ahead.
pub(crate) fn fresh(at: u64, now: u64) -> bool {
    let age = now as i128 - at as i128;
    age <= FRESH_SECS as i128 && age >= -(AHEAD_SECS as i128)
}

impl FootprintView {
    /// §12d, fail closed: whether a failed network tool `unit` (its file
    /// name) counts as protecting traffic at `now`. True unless the watch is
    /// attached and fresh, no unattributed change stands, and the unit's
    /// footprint exists, is fresh, is not protecting and is not marked
    /// unattributed. The hold's script applies the same rules to the files.
    pub fn protecting_now(&self, unit: &str, now: u64) -> bool {
        let healthy = matches!(self.watch, WatchState::Attached { at } if fresh(at, now));
        if !healthy || !self.unattributed.is_empty() {
            return true;
        }
        match self.units.get(unit) {
            None => true,
            Some(f) => !fresh(f.at, now) || f.protecting || f.unattributed,
        }
    }
}

impl FootprintView {
    /// Whether the footprints name every unit netwatch keeps one for at
    /// `now`: the watch is attached and fresh (the same rule as
    /// `protecting_now`), and no change stands unattributed. A wedged or dead
    /// netwatch leaves its last `attached <t>` behind; once that is stale it
    /// names nothing (fail closed: the daemon then lists systemd's units
    /// every tick, D27).
    pub fn names_every_footprint(&self, now: u64) -> bool {
        matches!(self.watch, WatchState::Attached { at } if fresh(at, now)) && self.unattributed.is_empty()
    }
}

impl FootprintView {
    /// Which of `tools` count as protecting traffic at `now` (§12d, fail
    /// closed): what the daemon carries in its observation.
    pub fn protecting(&self, tools: &[UnitId], now: u64) -> BTreeSet<UnitId> {
        tools.iter().filter(|u| self.protecting_now(&crate::file_name(u), now)).cloned().collect()
    }
}

/// The objects a unit has changed that still stand, and whether each one
/// steers traffic.
#[derive(Clone, Debug, Default)]
struct Standing {
    objects: BTreeMap<(ChangeKind, String), (Option<String>, bool)>,
    endpoints: BTreeSet<Endpoint>,
    /// WireGuard devices this unit configured (its generic netlink requests
    /// named them): where its `endpoints` come from (B-22 b). Each is bound
    /// to the device it named: the name, and the interface index the first
    /// read of it showed. A binding ends with that device (B-27).
    wireguard: BTreeMap<String, Option<u32>>,
    unattributed: bool,
}

/// Each unit's current footprint, kept from the kernel's reports (or the
/// fake's script). `apply` takes one attributed change; `lost` records an
/// event the ring buffer dropped; `view` renders what the files carry.
#[derive(Clone, Debug, Default)]
pub struct Tracker {
    units: BTreeMap<UnitId, Standing>,
    /// Steering changes that stand, attributed to nobody, with the interface
    /// a route goes out of.
    unattributed: BTreeMap<(ChangeKind, String), Option<String>>,
    /// Links that something created (a link kind; or created through
    /// netlink while watched, which a physical NIC never is). §12d's
    /// steering route is one over "an interface it created": a default route
    /// over the machine's own NIC is not one, watched or found at attach.
    virtual_ifaces: BTreeSet<String>,
    /// Each unit's latest invocation seen (not kept across restarts: the
    /// cgroups are read again on attach).
    invocations: BTreeMap<UnitId, Invocation>,
    /// A lost event could not be placed: everything counts as unattributed
    /// until the watch restarts (which re-reads the kernel's state).
    lost_unplaced: bool,
    /// The last WireGuard read failed: the peers (and so the endpoints the
    /// hold passes) are unknown. Object-bound: it clears with the next read
    /// that succeeds, not at a restart (a failed dump is the kernel's
    /// answer to a peer list changing under it, not an event nobody can
    /// place).
    wg_unread: bool,
    /// Steering objects found standing on attach that no footprint claimed:
    /// made while nobody watched (§12d, fail closed). Each clears when its
    /// object is removed.
    pre_attach: BTreeMap<(ChangeKind, String), Option<String>>,
    /// Steering routes found standing on attach over an interface a unit
    /// claims (object → interface): they protect through that interface.
    route_through: BTreeMap<String, String>,
    /// Per unit with an invocation: what made its current invocation
    /// protecting at any point (crate docs, "The hold's order").
    latched: BTreeMap<UnitId, Latch>,
    /// Per unit: what made it protecting while it had no live invocation
    /// (none known yet, or the current one ended). An ended invocation does
    /// nothing more, so this is the next one's, applied before its cgroup
    /// was seen (made between the cgroups drain and the ring drain).
    next_latch: BTreeMap<UnitId, Latch>,
    /// Bugs the hold-order property must catch (tests only): no latch at
    /// all; no carry to the next invocation.
    #[cfg(test)]
    pub(crate) no_latch: bool,
    #[cfg(test)]
    pub(crate) no_carry: bool,
}

/// The latch: an invocation found protecting once stays protecting, with
/// the `iface` and `endpoint` lines that justified it, until a new
/// invocation replaces it (reviewer, coordinator, Nov 3). What stands after
/// a tool dies is not what it did: a tun-based VPN's interface leaves with
/// its last process, before its cgroup goes, with no netlink request.
#[derive(Clone, Debug, Default)]
struct Latch {
    protecting: bool,
    ifaces: BTreeSet<String>,
    endpoints: BTreeSet<Endpoint>,
}

impl Latch {
    fn merge(&mut self, other: Latch) {
        self.protecting |= other.protecting;
        self.ifaces.extend(other.ifaces);
        self.endpoints.extend(other.endpoints);
    }
}

/// The tracker's claims, as `.state` keeps them across a restart of the
/// watch (a dot-file the hold does not read).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// (unit, kind, object, iface, steers)
    pub objects: Vec<(UnitId, ChangeKind, String, Option<String>, bool)>,
    pub endpoints: Vec<(UnitId, Endpoint)>,
    pub unattributed_units: Vec<UnitId>,
    /// (unit, WireGuard device it configured).
    #[serde(default)]
    pub wireguard: Vec<(UnitId, String)>,
    /// (unit, device name, interface index): the device a binding was
    /// first read to name (B-27); absent for one not read yet.
    #[serde(default)]
    pub wireguard_index: Vec<(UnitId, String, u32)>,
}

impl Claims {
    /// Every unit claimed for: an object, an endpoint, or an unattributed
    /// mark.
    pub fn units(&self) -> BTreeSet<UnitId> {
        let objects = self.objects.iter().map(|o| o.0.clone());
        let endpoints = self.endpoints.iter().map(|e| e.0.clone());
        let wireguard = self.wireguard.iter().map(|w| w.0.clone());
        objects.chain(endpoints).chain(wireguard).chain(self.unattributed_units.iter().cloned()).collect()
    }
}

impl Tracker {
    /// An interface keeps its identity when the kernel renames it. Preserve
    /// every owner's objects and route references, including attach-time
    /// state, WireGuard bindings and both invocation latches; the renamer
    /// gains no ownership and peer endpoints remain unchanged.
    pub fn rename_interface(&mut self, was: &str, now: &str) {
        if was == now {
            return;
        }
        let rename = |name: &mut String| {
            if name.as_str() == was {
                *name = now.to_string();
            }
        };
        let iface = |i: &mut Option<String>| {
            if let Some(i) = i {
                rename(i);
            }
        };
        for s in self.units.values_mut() {
            if let Some(index) = s.wireguard.remove(was) {
                s.wireguard.insert(now.to_string(), index);
            }
            if let Some(value) = s.objects.remove(&(ChangeKind::Interface, was.to_string())) {
                s.objects.insert((ChangeKind::Interface, now.to_string()), value);
            }
            for (i, _) in s.objects.values_mut() {
                iface(i);
            }
        }
        for objects in [&mut self.unattributed, &mut self.pre_attach] {
            if let Some(value) = objects.remove(&(ChangeKind::Interface, was.to_string())) {
                objects.insert((ChangeKind::Interface, now.to_string()), value);
            }
            for i in objects.values_mut() {
                iface(i);
            }
        }
        for i in self.route_through.values_mut() {
            rename(i);
        }
        if self.virtual_ifaces.remove(was) {
            self.virtual_ifaces.insert(now.to_string());
        }
        for latch in self.latched.values_mut().chain(self.next_latch.values_mut()) {
            if latch.ifaces.remove(was) {
                latch.ifaces.insert(now.to_string());
            }
        }
        self.relatch();
    }

    pub fn apply(&mut self, c: &Change) {
        self.apply_change(c);
        self.relatch();
    }

    fn apply_change(&mut self, c: &Change) {
        let key = (c.kind, c.object.clone());
        if c.removed {
            // An object gone is gone for everyone who claimed it, whoever
            // removed it (and a pre-attach one clears with it).
            for s in self.units.values_mut() {
                s.objects.remove(&key);
            }
            self.unattributed.remove(&key);
            self.pre_attach.remove(&key);
            if c.kind == ChangeKind::Interface {
                self.virtual_ifaces.remove(&c.object);
                // A deleted device ends every WireGuard binding to it, even
                // when a device of the same name and index is made again
                // before the next read (B-27).
                for s in self.units.values_mut() {
                    if s.wireguard.remove(&c.object).is_some() {
                        // Its peers went with it; what is left is read again.
                        s.endpoints.clear();
                    }
                }
            }
            if c.kind == ChangeKind::Route {
                self.route_through.remove(&c.object);
            }
            if c.kind == ChangeKind::Interface {
                // The kernel drops an interface's routes with it, without a
                // message for each: drop every claim on a route through it.
                let gone = Some(c.object.clone());
                for s in self.units.values_mut() {
                    s.objects.retain(|(k, _), (i, _)| !(*k == ChangeKind::Route && *i == gone));
                }
                self.route_through.retain(|_, i| Some(i.clone()) != gone);
                self.unattributed.retain(|(k, _), i| !(*k == ChangeKind::Route && *i == gone));
                self.pre_attach.retain(|(k, _), i| !(*k == ChangeKind::Route && *i == gone));
            }
            return;
        }
        if c.kind == ChangeKind::Interface {
            // Created through netlink: a virtual link (dummy, wireguard, tun).
            self.virtual_ifaces.insert(c.object.clone());
        }
        match &c.owner {
            Owner::Unattributed => {
                if !c.steers {
                    self.unattributed.remove(&key);
                } else {
                    self.unattributed.insert(key, c.iface.clone());
                }
            }
            Owner::Unit(u) => {
                let s = self.units.entry(u.clone()).or_default();
                if c.removed {
                    s.objects.remove(&key);
                } else {
                    s.objects.insert(key, (c.iface.clone(), c.steers));
                }
            }
        }
    }

    /// What `.state` keeps.
    pub fn claims(&self) -> Claims {
        let mut c = Claims::default();
        for (u, s) in &self.units {
            for ((k, o), (i, steers)) in &s.objects {
                c.objects.push((u.clone(), *k, o.clone(), i.clone(), *steers));
            }
            c.endpoints.extend(s.endpoints.iter().map(|e| (u.clone(), *e)));
            c.wireguard.extend(s.wireguard.keys().map(|d| (u.clone(), d.clone())));
            c.wireguard_index.extend(s.wireguard.iter().filter_map(|(d, i)| i.map(|i| (u.clone(), d.clone(), i))));
            if s.unattributed {
                c.unattributed_units.push(u.clone());
            }
        }
        c
    }

    /// §12d, on every attach (boot or restart): start from the claims kept
    /// before (`.state`, or the footprint files' `iface` lines when it is
    /// gone), keep each claim whose object still stands in `standing` (a
    /// snapshot of the kernel's steering state, as changes), drop the rest,
    /// and record every standing steering object nobody claims as
    /// pre-attach: it was made while nobody watched. A restart therefore
    /// never downgrades a footprint, and a change made in the gap fails
    /// closed until its object is gone.
    ///
    /// `virtual_ifaces` are the standing links that something created (they
    /// have a link kind: dummy, wireguard, tun, …). An unclaimed steering
    /// route counts as pre-attach only over one of those, or over no
    /// interface: a default route over a physical NIC no unit created (the
    /// machine's own uplink) is not "an interface it created" (§12d).
    pub fn attach(previous: &Claims, standing: &[Change], virtual_ifaces: &BTreeSet<String>) -> Tracker {
        let present: BTreeMap<(ChangeKind, String), &Change> =
            standing.iter().map(|c| ((c.kind, c.object.clone()), c)).collect();
        let mut t = Tracker { virtual_ifaces: virtual_ifaces.clone(), ..Default::default() };
        for (u, k, o, i, steers) in &previous.objects {
            if present.contains_key(&(*k, o.clone())) {
                t.apply(&Change {
                    owner: Owner::Unit(u.clone()),
                    kind: *k,
                    object: o.clone(),
                    iface: i.clone(),
                    steers: *steers,
                    removed: false,
                });
            }
        }
        for (u, e) in &previous.endpoints {
            t.add_endpoint(u, *e);
        }
        for (u, d) in &previous.wireguard {
            t.bind_wireguard(u, d);
        }
        for (u, d, i) in &previous.wireguard_index {
            if let Some(b) = t.units.get_mut(u).and_then(|s| s.wireguard.get_mut(d)) {
                *b = Some(*i);
            }
        }
        for u in &previous.unattributed_units {
            t.lost(Some(u));
        }
        let claimed: BTreeSet<(ChangeKind, String)> =
            t.units.values().flat_map(|s| s.objects.keys().cloned()).collect();
        for (key, c) in &present {
            if c.steers && !claimed.contains(key) {
                t.pre_attach.insert(key.clone(), c.iface.clone());
            }
        }
        // An unclaimed steering route over an interface a unit claims is
        // that unit's (it carries the unit's traffic), not pre-attach.
        let claimed_ifaces: BTreeSet<String> = t
            .units
            .values()
            .flat_map(|s| s.objects.iter())
            .filter(|((k, _), _)| *k == ChangeKind::Interface)
            .map(|((_, n), _)| n.clone())
            .collect();
        t.pre_attach.retain(|key, _| {
            let iface = present[key].iface.as_ref();
            !(key.0 == ChangeKind::Route
                && iface.is_some_and(|i| claimed_ifaces.contains(i) || !virtual_ifaces.contains(i)))
        });
        // Routes over a claimed interface still steer through it.
        for c in standing {
            if c.kind == ChangeKind::Route
                && c.steers
                && !claimed.contains(&(c.kind, c.object.clone()))
                && let Some(i) = &c.iface
                && claimed_ifaces.contains(i)
            {
                t.route_through.insert(c.object.clone(), i.clone());
            }
        }
        t
    }

    /// The claims the footprint files carry (each `iface` line), for an
    /// attach when `.state` is gone.
    pub fn claims_from_files(view: &FootprintView) -> Claims {
        let mut c = Claims::default();
        for (name, f) in &view.units {
            let u = UnitId::service(name);
            for i in &f.ifaces {
                c.objects.push((u.clone(), ChangeKind::Interface, i.clone(), Some(i.clone()), false));
            }
            c.endpoints.extend(f.endpoints.iter().map(|e| (u.clone(), *e)));
            if f.unattributed {
                c.unattributed_units.push(u);
            }
        }
        c
    }

    pub fn add_endpoint(&mut self, unit: &UnitId, e: Endpoint) {
        self.units.entry(unit.clone()).or_default().endpoints.insert(e);
        self.relatch();
    }

    /// B-22 (b): `unit` sent a generic netlink request that configures the
    /// WireGuard device `dev`. Its `endpoint` lines come from that device's
    /// peers, whoever owns the device now (coordinator, Nov 3): the claim
    /// goes to the unit the request's cgroup names. Bindings accumulate and
    /// are saved in `.state`; another request does not clear an older one.
    /// A binding lasts as long as the device it first named (B-27): a request
    /// is a fresh claim, whose device the next read pins by interface index.
    pub fn bind_wireguard(&mut self, unit: &UnitId, dev: &str) {
        self.bind_wireguard_at(unit, dev, None);
    }

    /// A request configured `dev`; `scan` is what the scan of the kernel's
    /// interface list said about its index: `Ok(Some(i))` pins at once,
    /// `Ok(None)` is a name with no device, and `Err` is a scan that failed,
    /// which fails closed (the peers are unknown) until a read succeeds,
    /// never "no such device" (rule 21).
    pub fn bind_wireguard_scanned(&mut self, unit: &UnitId, dev: &str, scan: Result<Option<u32>, String>) {
        match scan {
            Ok(index) => self.bind_wireguard_at(unit, dev, index),
            Err(_) => {
                self.wireguard_unread();
                self.bind_wireguard_at(unit, dev, None);
            }
        }
    }

    /// As [`Tracker::bind_wireguard`], pinned at once to the interface index
    /// the name has now (read at the request, from the kernel's own list),
    /// where it resolves: a binding pinned at its birth cannot be taken over
    /// by a device made later under the same name, and a rename before the
    /// first read still finds it by index. `None` (the name did not
    /// resolve: no such device yet) leaves it for the next read to pin, and
    /// a read without the name ends it.
    pub fn bind_wireguard_at(&mut self, unit: &UnitId, dev: &str, index: Option<u32>) {
        self.units.entry(unit.clone()).or_default().wireguard.insert(dev.to_string(), index);
    }

    /// B-22 (b): each unit that configured WireGuard devices takes exactly
    /// the endpoints of those devices' peers, as the kernel has them now: a
    /// peer changed with `wg set` follows, and a device that is gone has
    /// none (the latch keeps what an invocation found protecting with, for
    /// the hold to pass its peer). Returns whether anything changed.
    pub fn set_wireguard(&mut self, devices: &[crate::wg::Device]) -> bool {
        // A read that succeeded: whatever the last failed one left unknown
        // is known again.
        let mut changed = std::mem::take(&mut self.wg_unread);
        for s in self.units.values_mut() {
            if s.wireguard.is_empty() {
                continue;
            }
            // A binding is to a device, not to its name (B-27). Once a read
            // has pinned it by interface index:
            // - the name on a device with another index (made again between
            //   reads, by anyone) ends it;
            // - the name gone, with the index standing under another name,
            //   is a rename the read saw before its event did: the binding
            //   follows the device (the event, when it comes, finds nothing
            //   left to move);
            // - the name gone, and the index too, is a deleted device: it
            //   ends.
            // A binding that did not resolve to a device at its request (no
            // such device yet) and that no read has pinned ends with a read
            // without its name (a device made later under it is not this
            // unit's). A unit that configures the device again sends a
            // request, which binds it afresh.
            let old = std::mem::take(&mut s.wireguard);
            for (name, index) in old {
                match devices.iter().find(|d| d.name == name) {
                    Some(d) if index.is_none_or(|i| i == d.ifindex) => {
                        s.wireguard.insert(name, Some(d.ifindex));
                    }
                    Some(_) => {}
                    None => match index {
                        None => {}
                        Some(i) => {
                            if let Some(d) = devices.iter().find(|d| d.ifindex == i) {
                                s.wireguard.insert(d.name.clone(), Some(i));
                            }
                        }
                    },
                }
            }
            let now: BTreeSet<Endpoint> = devices
                .iter()
                .filter(|d| s.wireguard.contains_key(&d.name))
                .flat_map(|d| d.endpoints.iter().copied())
                .collect();
            if s.endpoints != now {
                s.endpoints = now;
                changed = true;
            }
        }
        if changed {
            self.relatch();
        }
        changed
    }

    /// Who owns interface `name` (B-22 a, `dns::charges`): its creators (a
    /// claim on the interface) and the units that added a steering route
    /// over it.
    pub fn interface_owners(&self, name: &str) -> crate::dns::Owners {
        let mut o = crate::dns::Owners::default();
        for (u, s) in &self.units {
            for ((k, _), (i, steers)) in &s.objects {
                match k {
                    ChangeKind::Interface if i.as_deref() == Some(name) => {
                        o.creators.insert(u.clone());
                    }
                    ChangeKind::Route if *steers && i.as_deref() == Some(name) => {
                        o.routers.insert(u.clone());
                    }
                    _ => {}
                }
            }
        }
        o
    }

    /// The DNS and proxy charges standing now (compared with a fresh
    /// computation, so a pass that changes nothing writes nothing).
    pub fn dns_charges(&self) -> BTreeMap<(ChangeKind, String), crate::dns::Charge> {
        let mut out: BTreeMap<(ChangeKind, String), crate::dns::Charge> = BTreeMap::new();
        for (u, s) in &self.units {
            for key in s.objects.keys().filter(|(k, _)| matches!(k, ChangeKind::Dns | ChangeKind::Proxy)) {
                out.entry(key.clone()).or_default().owners.insert(u.clone());
            }
        }
        for key in self.unattributed.keys().filter(|(k, _)| matches!(k, ChangeKind::Dns | ChangeKind::Proxy)) {
            out.entry(key.clone()).or_default().unknown = true;
        }
        out
    }

    /// The links something created (virtual), as the tracker knows them.
    pub fn virtual_links(&self) -> &BTreeSet<String> {
        &self.virtual_ifaces
    }

    /// B-22 (a): replace every DNS and proxy object with `charges`. Nothing
    /// is remembered between passes (the rule is recomputed from the
    /// settings and the footprints each time), so an object absent from
    /// `charges` is gone for everyone: a charge cannot stick. An `unknown`
    /// charge is an object-bound unattributed mark; an owned one is the
    /// owners' claim.
    pub fn set_dns(&mut self, charges: &BTreeMap<(ChangeKind, String), crate::dns::Charge>) {
        let own = |k: &(ChangeKind, String)| matches!(k.0, ChangeKind::Dns | ChangeKind::Proxy);
        for s in self.units.values_mut() {
            s.objects.retain(|k, _| !own(k));
        }
        self.unattributed.retain(|k, _| !own(k));
        self.pre_attach.retain(|k, _| !own(k));
        for (key, c) in charges {
            for u in &c.owners {
                self.units.entry(u.clone()).or_default().objects.insert(key.clone(), (None, true));
            }
            if c.unknown {
                self.unattributed.insert(key.clone(), None);
            }
        }
        self.relatch();
    }

    /// The unit's latest invocation as its cgroup shows it; whether it
    /// changed. A new invocation (a new id, or a new cgroup whose id is
    /// not read yet) resets the latch; an id read late, or `ended`, does not.
    pub fn set_invocation(&mut self, unit: &UnitId, inv: Invocation) -> bool {
        let before = self.invocations.get(unit);
        if before == Some(&inv) {
            return false;
        }
        let new = match (before.and_then(|b| b.id.as_ref()), inv.id.as_ref()) {
            (Some(a), Some(b)) => a != b,
            (Some(_), None) => true,
            (None, _) => before.is_none(),
        };
        if new {
            // The new invocation starts from what was seen while there was
            // no live one; one replaced before it ended (its removal and the
            // next start seen at once) passes on its latch too: whose events
            // those were is not known, so fail closed.
            let ended = before.is_none_or(|b| b.ended);
            let mut l = self.next_latch.remove(unit).unwrap_or_default();
            #[cfg(test)]
            if self.no_carry {
                l = Latch::default();
            }
            if let Some(old) = self.latched.remove(unit).filter(|_| !ended) {
                l.merge(old);
            }
            if l.protecting {
                self.latched.insert(unit.clone(), l);
            }
        }
        self.invocations.insert(unit.clone(), inv);
        self.relatch();
        true
    }

    /// The virtual links standing now (`host::read_virtual_ifaces`): read
    /// live each tick, so a tun made by ioctl or a link moved in from
    /// another netns is never taken for a physical NIC. An interface gone
    /// from it no longer counts for what stands, but stays in the latch of
    /// an invocation it made protecting.
    pub fn set_virtual(&mut self, live: BTreeSet<String>) {
        self.virtual_ifaces = live;
        self.relatch();
    }

    /// Latch what makes each unit protecting now: into its current
    /// invocation's latch, and while it has no live one, into the next's.
    fn relatch(&mut self) {
        #[cfg(test)]
        if self.no_latch {
            return;
        }
        let units: Vec<UnitId> = self.units.keys().cloned().collect();
        for u in units {
            let (protecting, ifaces, endpoints) = self.standing(&u);
            if !protecting {
                continue;
            }
            let l = Latch { protecting, ifaces, endpoints };
            let inv = self.invocations.get(&u);
            if inv.is_none_or(|i| i.ended) {
                self.next_latch.entry(u.clone()).or_default().merge(l.clone());
            }
            if inv.is_some() {
                self.latched.entry(u).or_default().merge(l);
            }
        }
    }

    /// A WireGuard read failed (an interrupted or failed dump): fail closed
    /// until one succeeds.
    pub fn wireguard_unread(&mut self) {
        self.wg_unread = true;
    }

    /// An event was lost. With the unit known, its footprint is marked
    /// unattributed; without, the global marker stands.
    pub fn lost(&mut self, unit: Option<&UnitId>) {
        match unit {
            Some(u) => self.units.entry(u.clone()).or_default().unattributed = true,
            None => self.lost_unplaced = true,
        }
    }

    /// The footprint of `unit` now, confirmed at `at`: what stands, and
    /// what its current invocation latched.
    pub fn footprint(&self, unit: &UnitId, at: u64) -> Footprint {
        let inv = self.invocations.get(unit);
        let invocation = inv.and_then(|i| i.id.clone());
        let ended = inv.is_some_and(|i| i.ended && i.id.is_some());
        // A cgroup whose id is not read yet reads as protecting, but is not
        // latched: it says nothing of what the invocation did.
        let unknown = inv.is_some_and(|i| i.id.is_none());
        let (protecting, mut ifaces, mut endpoints) = self.standing(unit);
        let latch = self.latched.get(unit).filter(|_| inv.is_some());
        if let Some(l) = latch {
            ifaces.extend(l.ifaces.iter().cloned());
            endpoints.extend(l.endpoints.iter().cloned());
        }
        let unattributed = self.units.get(unit).is_some_and(|s| s.unattributed);
        Footprint {
            at,
            protecting: unknown || protecting || latch.is_some_and(|l| l.protecting),
            ifaces,
            endpoints,
            unattributed,
            invocation,
            ended,
            unknown,
        }
    }

    /// Whether what stands of `unit`'s changes protects, and the `iface`
    /// and `endpoint` lines that go with it.
    fn standing(&self, unit: &UnitId) -> (bool, BTreeSet<String>, BTreeSet<Endpoint>) {
        let Some(s) = self.units.get(unit) else {
            return (false, BTreeSet::new(), BTreeSet::new());
        };
        // Only a virtual link can be one a tool created; a physical NIC is
        // registered by its driver, whoever's context that runs in.
        let created: BTreeSet<String> = s
            .objects
            .iter()
            .filter(|((k, name), _)| *k == ChangeKind::Interface && self.virtual_ifaces.contains(name))
            .map(|((_, name), _)| name.clone())
            .collect();
        // §12d: an interface the unit created that carries a default or
        // all-covering route protects, whoever added the route; so do its own
        // catch-all rules, DNS, proxy and firewall changes. A route alone
        // does not: a default route over an interface the unit did not create
        // (NetworkManager's DHCP route over wlan0) steers nothing of its own,
        // watched or found at attach (coordinator, Nov 2). `iface` lines name
        // the created interfaces that steer: what the hold passes.
        let mut ifaces: BTreeSet<String> = self.steering_ifaces().intersection(&created).cloned().collect();
        // (coordinator, Nov 2 and 3; the spec reads "...over a virtual
        // interface it did not create...") A default or all-covering route
        // the unit added over a *virtual* link it did not create makes it
        // protecting too: one another unit made (OpenVPN on a persistent tun
        // a setup unit made: both hold), one moved in from another netns, one
        // made before the watch attached. Virtual is the live sysfs check, so
        // a route over a physical NIC (NetworkManager's DHCP default over
        // wlan0) still steers nothing of the unit's own. Leans fail-closed.
        for ((k, _), (i, steers)) in &s.objects {
            if *k == ChangeKind::Route
                && *steers
                && let Some(i) = i
                && self.virtual_ifaces.contains(i)
            {
                ifaces.insert(i.clone());
            }
        }
        let own = |k: &ChangeKind| !matches!(k, ChangeKind::Interface | ChangeKind::Route);
        // A change charged here that could not be fully attributed counts as
        // protecting (fail closed), and the file says so: `protecting yes`
        // with its `unattributed` line, as the hold reads it anyway.
        let protecting =
            s.unattributed || !ifaces.is_empty() || s.objects.iter().any(|((k, _), (_, steers))| *steers && own(k));
        (protecting, ifaces, s.endpoints.clone())
    }

    /// Interfaces some standing steering route goes out of, whoever made it.
    fn steering_ifaces(&self) -> BTreeSet<String> {
        self.units
            .values()
            .flat_map(|s| s.objects.iter())
            .filter(|((k, _), (_, steers))| *k == ChangeKind::Route && *steers)
            .filter_map(|(_, (iface, _))| iface.clone())
            .chain(self.route_through.values().cloned())
            .chain(
                self.unattributed.iter().filter(|((k, _), _)| *k == ChangeKind::Route).filter_map(|(_, i)| i.clone()),
            )
            .collect()
    }

    /// What the files carry: a footprint for every network tool in `tools`
    /// (absent from the tracker: `protecting no`), confirmed at `now`.
    pub fn view(&self, watch: WatchState, tools: &[UnitId], now: u64) -> FootprintView {
        let units = tools.iter().map(|u| (crate::file_name(u), self.footprint(u, now))).collect();
        // An unattributed route over a physical NIC steers nothing (the same
        // rule as at attach); over a virtual link, or none, it fails closed.
        let mut why: Vec<String> = self
            .unattributed
            .iter()
            .filter(|((k, _), i)| {
                !(*k == ChangeKind::Route && i.as_ref().is_some_and(|i| !self.virtual_ifaces.contains(i)))
            })
            .map(|((k, o), _)| format!("{k:?} {o}: no unit made it"))
            .collect();
        why.extend(self.pre_attach.keys().map(|(k, o)| format!("pre-attach {k:?} {o}")));
        if self.lost_unplaced {
            why.push("an event was lost and could not be placed".into());
        }
        if self.wg_unread {
            why.push("the WireGuard peers could not be read".into());
        }
        FootprintView { watch, unattributed: why, units }
    }
}

#[cfg(test)]
#[path = "rename_props.rs"]
mod rename_props;

#[cfg(test)]
mod names_every_footprint_tests {
    use super::*;

    /// Fresh is at most `FRESH_SECS` old and at most `AHEAD_SECS` ahead; a
    /// failed or unknown watch, or a change standing unattributed, names
    /// nothing.
    #[test]
    fn only_a_fresh_attached_watch_with_nothing_unattributed_names_every_footprint() {
        let now = 1000;
        let at = |at| FootprintView { watch: WatchState::Attached { at }, ..Default::default() };
        assert!(at(now).names_every_footprint(now));
        assert!(at(now - FRESH_SECS).names_every_footprint(now), "exactly FRESH_SECS old");
        assert!(!at(now - FRESH_SECS - 1).names_every_footprint(now), "stale: a dead netwatch's last heartbeat");
        assert!(at(now + AHEAD_SECS).names_every_footprint(now));
        assert!(!at(now + AHEAD_SECS + 1).names_every_footprint(now), "too far ahead");
        let mut v = at(now);
        v.unattributed = vec!["Route default: no unit made it".into()];
        assert!(!v.names_every_footprint(now), "a change unattributed");
        let failed = FootprintView { watch: WatchState::Failed { reason: "no BTF".into() }, ..Default::default() };
        assert!(!failed.names_every_footprint(now));
        assert!(!FootprintView::default().names_every_footprint(now), "unknown");
    }
}
