// SPDX-License-Identifier: Apache-2.0
//! The order the stages of a Containerfile are built in: which of them the
//! target needs, which can run together, and the stages that run apart.

use super::*;

/// The stage `name` (or index) among the first `before` of `stages`.
pub(super) fn stage_before(
    stages: &[velarx_wire::parse::Stage],
    name: &str,
    before: usize,
) -> Option<usize> {
    stages[..before]
        .iter()
        .position(|s| {
            s.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
        .or_else(|| name.parse::<usize>().ok().filter(|i| *i < before))
}

impl<'a> Build<'a> {
    /// Before the first step: the global arguments, the stages the build
    /// makes, and whether it may have the entitlements they need.
    pub(super) fn plan(&mut self, target: usize) -> BuildResult<Vec<bool>> {
        for i in &self.file.global_args {
            // (a global argument declared again has no outer value)
            let declared = self.declare_args(i, &lookup(&self.global_args), &[])?;
            for (name, value) in declared {
                set_kv(&mut self.global_args, &name, value);
            }
        }
        let needed = self.needed_stages(target);
        self.svc.require(
            &self.opts.allow,
            &entitlement::needs(&self.file, &needed[..=target], self.opts.network.as_deref()),
        )?;
        Ok(needed)
    }

    /// A build of the stage `index` that runs next to others: it has the
    /// images of the stages built so far, and numbers its steps from
    /// `step`.  What it says goes to `out`; `cancel` stops it.
    pub(super) fn fork(
        &self,
        step: usize,
        out: mpsc::Sender<BuildProgress>,
        cancel: Cancel,
    ) -> BuildResult<Build<'a>> {
        Ok(Build {
            svc: self.svc,
            ctx: self.ctx,
            opts: self.opts,
            out: Some(out),
            cancel,
            file: self.file.clone(),
            ignore: self.ctx.ignore()?,
            digest: self.digest,
            global_args: self.global_args.clone(),
            stage_images: self.stage_images.clone(),
            stage_bases: self.stage_bases.clone(),
            intermediates: Vec::new(),
            cached: Default::default(),
            step,
            work: tempfile::Builder::new()
                .prefix("stage-")
                .tempdir_in(self.work.path())?,
            seq: 0,
            hold: None,
            hold_name: self.hold_name.clone(),
            squash_space: self.svc.scratch.reservation(),
            platform: self.platform.clone(),
            run_dir: None,
            target: self.target,
            policy: self.policy.clone(),
        })
    }

    /// The stages the target needs, `jobs` of them at the same time as
    /// their dependencies allow (`--jobs`).  A stage numbers its steps as it
    /// would build alone after the stages before it; what a stage says is
    /// held back until the stages before it have said theirs, so that the
    /// log is the one of a build one stage after the other.  The first
    /// stage that fails stops the others.
    async fn run_stages_together(
        &mut self,
        target: usize,
        needed: &[bool],
        jobs: usize,
    ) -> BuildResult<()> {
        use futures::stream::{FuturesUnordered, StreamExt};
        let stages: Vec<usize> = (0..=target).filter(|i| needed[*i]).collect();
        let mut first_step = vec![0; target + 1];
        let mut steps = 0;
        for i in &stages {
            first_step[*i] = steps;
            steps += 1 + self.file.stages[*i].instrs.len();
        }
        let deps: Vec<Vec<usize>> = (0..=target).map(|i| self.dependencies(i)).collect();
        let mut done = vec![false; target + 1];
        let mut started = vec![false; target + 1];
        let mut flushed = vec![false; target + 1];
        let mut said: Vec<Option<mpsc::Receiver<BuildProgress>>> =
            (0..=target).map(|_| None).collect();
        let mut running = FuturesUnordered::new();
        let mut failed: Option<BuildError> = None;
        let (stop, stopped) = Cancel::new();
        let cancel = self.cancel.or(&stopped);
        loop {
            // the stages whose dependencies are built, in order
            for &i in &stages {
                if failed.is_some() || running.len() >= jobs {
                    break;
                }
                if started[i] || !deps[i].iter().all(|d| done[*d] || !needed[*d]) {
                    continue;
                }
                started[i] = true;
                let (tx, rx) = mpsc::channel(256);
                said[i] = Some(rx);
                let child = self.fork(first_step[i], tx, cancel.clone())?;
                running.push(Self::stage_apart(child, i, i == target));
            }
            if running.is_empty() {
                break;
            }
            // the first stage whose output is not out speaks as it goes
            let speaker = stages.iter().copied().find(|i| !flushed[*i]);
            let voice = speaker.and_then(|i| said[i].as_mut());
            let (finished, spoken) = tokio::select! {
                f = running.next() => (f, None),
                p = async {
                    match voice {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => (None, p),
            };
            if let Some(p) = spoken {
                self.send(p).await;
            }
            if let Some((i, result, left)) = finished {
                done[i] = true;
                self.intermediates.extend(left.intermediates);
                self.cached.extend(left.cached);
                match result {
                    Ok(id) => {
                        self.stage_images[i] = Some(id);
                        self.stage_bases[i] = left.base;
                    }
                    Err(e) => {
                        failed.get_or_insert(e);
                        let _ = stop.send(true);
                    }
                }
                // what the stages that are done have said, in order
                while let Some(i) = stages.iter().copied().find(|i| !flushed[*i]) {
                    if !done[i] {
                        break;
                    }
                    if let Some(mut rx) = said[i].take() {
                        while let Some(p) = rx.recv().await {
                            self.send(p).await;
                        }
                    }
                    flushed[i] = true;
                }
            }
        }
        // what the stages that did not speak have said
        for rx in said.iter_mut().flatten() {
            while let Some(p) = rx.recv().await {
                self.send(p).await;
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Build the stage `index` of `child`, and say what it leaves.
    async fn stage_apart(
        mut child: Build<'a>,
        index: usize,
        last: bool,
    ) -> (usize, BuildResult<String>, Left) {
        let result = child.stage(index, last).await;
        let left = Left {
            base: std::mem::take(&mut child.stage_bases[index]),
            intermediates: std::mem::take(&mut child.intermediates),
            cached: std::mem::take(&mut child.cached),
        };
        (index, result, left)
    }

    pub(super) async fn run(&mut self, target: usize, needed: &[bool]) -> BuildResult<String> {
        // (`--jobs`: 0 is as many as there are)
        let jobs = match self.opts.flags.jobs {
            0 => usize::MAX,
            n => n as usize,
        };
        if jobs > 1 && needed.iter().filter(|n| **n).count() > 1 {
            self.run_stages_together(target, needed, jobs).await?;
        } else {
            for (index, _) in needed
                .iter()
                .enumerate()
                .take(target + 1)
                .filter(|(_, n)| **n)
            {
                let id = self.stage(index, index == target).await?;
                self.stage_images[index] = Some(id);
            }
        }
        let id = self.stage_images[target]
            .clone()
            .ok_or_else(|| BuildError::Parse("the target stage was not built".into()))?;
        let id = self.sbom(id).await?;
        for t in &self.opts.tags {
            let name = self.svc.image_service.tag_local(&id, t).await?;
            self.say(format!("Successfully tagged {name}\n")).await;
        }
        Ok(id)
    }

    /// The stages the build makes: those the target uses (FROM, COPY
    /// --from, RUN --mount from=, transitively), or with
    /// `--skip-unused-stages=false` all of them up to it.  A reference
    /// with a variable may name any stage before.
    fn needed_stages(&self, target: usize) -> Vec<bool> {
        let n = self.file.stages.len();
        let mut need = vec![!self.opts.flags.skip_unused_stages; n];
        need[target] = true;
        for i in (0..=target).rev() {
            if !need[i] {
                continue;
            }
            for j in self.dependencies(i) {
                need[j] = true;
            }
        }
        need
    }

    /// The stages before `i` that it uses (FROM, COPY --from, RUN --mount
    /// from=); a reference with a variable may name any of them.
    fn dependencies(&self, i: usize) -> Vec<usize> {
        let lookup = lookup(&self.global_args);
        let stages = &self.file.stages;
        let s = &stages[i];
        let mut refs =
            vec![parse::expand(&s.base, self.file.escape, &lookup)
                .unwrap_or_else(|_| s.base.clone())];
        for instr in &s.instrs {
            for f in &instr.flags {
                if let Some(v) = f.strip_prefix("--from=") {
                    refs.push(v.to_string());
                }
                if let Some(m) = f.strip_prefix("--mount=") {
                    refs.extend(
                        m.split(',')
                            .filter_map(|kv| kv.strip_prefix("from="))
                            .map(str::to_string),
                    );
                }
            }
        }
        let mut found = Vec::new();
        for r in refs {
            if r.contains('$') {
                return (0..i).collect();
            }
            found.extend(stage_before(stages, &r, i));
        }
        found
    }

    /// The image of the stage `name` (or index) built before `before`.
    pub(super) fn stage_image(&self, name: &str, before: usize) -> Option<String> {
        stage_before(&self.file.stages, name, before).and_then(|i| self.stage_images[i].clone())
    }
}
