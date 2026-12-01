-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: a model of the policy of the engine (`policy::check`) and of the
-- application of an adjustment (`adjust::apply`) of crates/nri-core, for the parts of a container
-- that the policy exists to protect: the mounts, the rules of the device cgroup, the seccomp
-- filter, the namespaces, the path of the cgroups, the annotations and the cgroup files.
--
-- Why it is needed: the claim of Spec.lean, "a plugin cannot widen a container beyond policy", is
-- about what `apply` makes of what `check` lets through.  Both are written here in the small form
-- Lean can reason about: a path is the list of its components (so "under" is "begins with"), and
-- what the code compares as text (a key, a path, a flag) is a number or a list of numbers.  What
-- is not here is what the policy does not protect (values of resources, environment, arguments).
--
-- Read before this file: the header of crates/nri-core/src/policy.rs.
--
-- Notation: `l.any p` and `l.all p` say that some, or every, element of `l` satisfies `p`;
-- `x != y` is "not equal" as a boolean; `a ++ b` is the list `a` followed by the list `b`.
namespace NriModel

/-- A path of the container, clean: the list of its components; the root `/` is `[]`. -/
abbrev Path := List Nat

/-- What the engine knows of the container (`Facts` of policy.rs), and the two rules that depend on
names: which annotations are reserved, and which cgroup files a plugin may write. -/
structure Facts where
  privileged : Bool
  image : List Path
  proc : Path
  sys : Path
  reserved : Nat → Bool
  fileOk : Nat → Bool

/-- What the operator allows (`Policy` of policy.rs), for what the model protects. -/
structure Policy where
  allowSeccomp : Bool

/-- The seccomp filter of a container: none, the engine's, or the policy of a plugin, which allows
everything or not (`Seccomp` of model.rs). -/
inductive Seccomp where
  | none
  | engine
  | policy (everything : Bool)
  deriving DecidableEq

/-- A mount, by where it is and where it is from (the rest of a mount is not protected). -/
structure Mount where
  dest : Path
  src : Nat

/-- A rule of the device cgroup: `none` for a major or a minor is every one. -/
structure Rule where
  allow : Bool
  major : Option Nat
  minor : Option Nat

/-- An edit of the mounts in an adjustment (`Edit<Mount>`). -/
inductive MountEdit where
  | set (m : Mount)
  | remove (d : Path)

/-- The merged adjustment, for what the model protects (`Adjustment` of model.rs): mount edits;
the major and minor of the device nodes added; a seccomp policy (with whether it allows everything);
the namespaces edited, the path of the cgroups, annotations set or removed (a key and a value, or
none), cgroup files set. -/
structure Adj where
  mounts : List MountEdit
  devices : List (Nat × Nat)
  seccomp : Option Bool
  namespaces : List Nat
  cgroupsPath : Option Nat
  annotations : List (Nat × Option Nat)
  files : List (Nat × Nat)

/-- The container, for what the model protects (`Spec` of model.rs). -/
structure Container where
  mounts : List Mount
  rules : List Rule
  seccomp : Seccomp
  namespaces : List Nat
  cgroupsPath : Option Nat
  annotations : Nat → Option Nat
  files : Nat → Option Nat

/-- `d` is `base` or below it. -/
def Under (d base : Path) : Bool := base.isPrefixOf d

/-- `d` is at or under a mount of the image. -/
def InImage (f : Facts) (d : Path) : Bool := f.image.any fun t => Under d t

/-- `d` is at, under or over (above) a mount of the image: a mount there would hide one. -/
def OverImage (f : Facts) (d : Path) : Bool := f.image.any fun t => Under d t || Under t d

/-- `d` is at or under `/proc` or `/sys` of a container that is not privileged. -/
def System (f : Facts) (d : Path) : Bool := !f.privileged && (Under d f.proc || Under d f.sys)

/-- A place where a plugin may add a mount: not the root, not over the image, not in the system
directories (`Checker::mount`). -/
def GoodMount (f : Facts) (d : Path) : Bool := d != [] && !OverImage f d && !System f d

/-- What the check says of one edit of the mounts. -/
def checkMount (f : Facts) : MountEdit → Bool
  | .set m => GoodMount f m.dest
  | .remove d => !InImage f d && !System f d

/-- `check`: whether the engine lets the adjustment through. -/
def check (pol : Policy) (f : Facts) (a : Adj) : Bool :=
  a.mounts.all (checkMount f) &&
  (match a.seccomp with
   | none => true
   | some everything => pol.allowSeccomp && (f.privileged || !everything)) &&
  a.namespaces.isEmpty && a.cgroupsPath.isNone &&
  a.annotations.all (fun e => !f.reserved e.1) &&
  a.files.all (fun e => f.fileOk e.1)

/-- The mounts after one edit (`mounts` of adjust.rs): the mounts at the destination go, then the
new one is added. -/
def stepMount (ms : List Mount) : MountEdit → List Mount
  | .set m => ms.filter (fun x => x.dest != m.dest) ++ [m]
  | .remove d => ms.filter (fun x => x.dest != d)

/-- A map with the value of one key changed. -/
def upd (g : Nat → Option Nat) (k : Nat) (v : Option Nat) : Nat → Option Nat :=
  fun k' => if k' = k then v else g k'

/-- `apply`: the container after the adjustment.  A device node adds a rule for its own major and
minor; a policy replaces the filter; the namespaces and the path of the cgroups are changed when
the adjustment says so (the claim is that it never does after a check). -/
def apply (c : Container) (a : Adj) : Container where
  mounts := a.mounts.foldl stepMount c.mounts
  rules := c.rules ++ a.devices.map fun d => { allow := true, major := some d.1, minor := some d.2 }
  seccomp := match a.seccomp with
    | none => c.seccomp
    | some everything => .policy everything
  namespaces := c.namespaces ++ a.namespaces
  cgroupsPath := a.cgroupsPath.or c.cgroupsPath
  annotations := a.annotations.foldl (fun g e => upd g e.1 e.2) c.annotations
  files := a.files.foldl (fun g e => upd g e.1 (some e.2)) c.files

end NriModel
