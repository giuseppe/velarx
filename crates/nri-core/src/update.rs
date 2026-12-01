// SPDX-License-Identifier: Apache-2.0
//! The application of resources to resources: the new resources of a
//! container from an update (`UpdateContainer`, `UpdateContainers`,
//! `StopContainer`) or from the adjustment of its creation.

use crate::model::{Cpu, Memory, Resources};

impl Resources {
    /// Make the changes of `r`: each field that is set replaces that of
    /// `self`; hugepage limits replace those of the page size, and the cgroup
    /// files are added to the files already set; rules of the device cgroup
    /// are added.
    ///
    /// Three fields have a rule of their own, as in nri's generator:
    /// - a memory limit of 0 is no change, and a limit sets the swap limit to
    ///   the same value, unless the swap limit is set too (no swap);
    /// - a limit of pids of -1 removes the limit, and one under -1 is no
    ///   change;
    /// - the classes of block I/O and RDT are not applied: the engine has
    ///   no classes to resolve them with (the policy refuses them).
    pub fn apply(&mut self, r: &Resources) {
        self.memory.apply(&r.memory);
        self.cpu.apply(&r.cpu);
        for h in &r.hugepage_limits {
            match self
                .hugepage_limits
                .iter_mut()
                .find(|m| m.page_size == h.page_size)
            {
                Some(mine) => mine.limit = h.limit,
                None => self.hugepage_limits.push(h.clone()),
            }
        }
        for (k, v) in &r.unified {
            self.unified.insert(k.clone(), v.clone());
        }
        self.devices.extend(r.devices.iter().cloned());
        match r.pids {
            Some(-1) => self.pids = None,
            Some(n) if n >= 0 => self.pids = Some(n),
            _ => {}
        }
    }
}

impl Memory {
    fn apply(&mut self, m: &Memory) {
        if let Some(limit) = m.limit.filter(|l| *l != 0) {
            self.limit = Some(limit);
            self.swap = Some(m.swap.unwrap_or(limit));
        } else if let Some(swap) = m.swap {
            self.swap = Some(swap);
        }
        set(&mut self.reservation, m.reservation);
        set(&mut self.kernel, m.kernel);
        set(&mut self.kernel_tcp, m.kernel_tcp);
        set(&mut self.swappiness, m.swappiness);
        set(&mut self.disable_oom_killer, m.disable_oom_killer);
        set(&mut self.use_hierarchy, m.use_hierarchy);
    }
}

impl Cpu {
    fn apply(&mut self, c: &Cpu) {
        set(&mut self.shares, c.shares);
        set(&mut self.quota, c.quota);
        set(&mut self.period, c.period);
        set(&mut self.realtime_runtime, c.realtime_runtime);
        set(&mut self.realtime_period, c.realtime_period);
        if !c.cpus.is_empty() {
            self.cpus = c.cpus.clone();
        }
        if !c.mems.is_empty() {
            self.mems = c.mems.clone();
        }
    }
}

fn set<T: Copy>(to: &mut Option<T>, from: Option<T>) {
    if from.is_some() {
        *to = from;
    }
}
