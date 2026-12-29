-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the tables of words of the crate (the runtime options, the ignored ones,
-- the options of `-v`, the propagations) as Lean sees them: each word function returns the bytes
-- of the word of its number.
-- Why it is needed: the parsers compare a text with these words, so every claim of what they
-- accept goes through the table.
-- Read before this file: Spec.lean, Basics.lean.
import VolspecCore.Basics
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
set_option linter.unusedTactic false
set_option linter.unnecessarySeqFocus false
set_option maxHeartbeats 2000000
namespace VolspecCore

/-- `word` gives the word of the runtime option of that number. -/
@[step] theorem word_says (id : Std.U8) (h : id.val < 29) :
    word id ⦃ w => Bytes w.val = RuntimeWords[id.val]! ⦄ := by
  unfold word
  split
  all_goals first
    | (simp_all [RuntimeWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE]; done)
    | (simp_all [RuntimeWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE] <;> rfl)
    | (have last : id.val = 28 := by simp [lit8] at *; omega
       simp [last, RuntimeWords, W, Bytes, W_MAX])

/-- `ignored` gives the word of the ignored option of that number (the last for every number
above two). -/
@[step] theorem ignored_says (id : Std.U8) (h : id.val < 4) :
    ignored id ⦃ w => Bytes w.val = IgnoredWords[id.val]! ⦄ := by
  unfold ignored
  split
  all_goals first
    | (simp_all [IgnoredWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE]; done)
    | (simp_all [IgnoredWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE] <;> rfl)
    | (have last : id.val = 3 := by simp [lit8] at *; omega
       simp [last, IgnoredWords, W, Bytes, I_DEFAULT])

/-- `option_word` gives the word of the option of that number in the table. -/
@[step] theorem option_word_says (i : Std.U8) (h : i.val < 16) :
    option_word i ⦃ w => Bytes w.val = OptionTable[i.val]! ⦄ := by
  unfold option_word
  split
  all_goals first
    | (simp_all [OptionTable, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE]; done)
    | (simp_all [OptionTable, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE] <;> rfl)
    | (have last : i.val = 15 := by simp [lit8] at *; omega
       simp [last, OptionTable, W, Bytes, OW_RBIND])

/-- `propagation_at` and `propagation_word`: the words of the propagations, by their place. -/
theorem propagation_word_says (i : Std.U8) (h : i.val < 8) :
    ∃ p w, propagation_at i = ok p ∧ propagation_word p = ok w ∧
      Bytes w.val = PropagationWords[i.val]! := by
  unfold propagation_at
  split
  all_goals first
    | (refine ⟨_, _, rfl, rfl, ?_⟩
       simp_all [propagation_word, PropagationWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE]; done)
    | (refine ⟨_, _, rfl, rfl, ?_⟩
       simp_all [propagation_word, PropagationWords, W, Bytes, W_SUID, W_NOSUID, W_DEV, W_NODEV, W_EXEC, W_NOEXEC, W_SYNC, W_DIRSYNC, W_ASYNC, W_ATIME, W_NOATIME, W_DIRATIME, W_NODIRATIME, W_RELATIME, W_NORELATIME, W_STRICTATIME, W_NOSTRICTATIME, W_SYMFOLLOW, W_NOSYMFOLLOW, W_RRO, W_SRC_NOFOLLOW, W_DEST_NOFOLLOW, W_NOSWAP, W_COPY_SYMLINK, W_UID, W_GID, W_PTMXMODE, W_NEWINSTANCE, W_MAX, I_DELEGATED, I_CACHED, I_CONSISTENT, I_DEFAULT, OW_Z, OW_BIG_Z, OW_OVERLAY, OW_CHOWN, OW_IDMAP, OW_NO_DEREFERENCE, OW_UPPERDIR, OW_WORKDIR, OW_IDMAP_EQ, OW_RO, OW_READONLY, OW_RW, OW_NOCOPY, OW_COPY, OW_BIND, OW_RBIND, P_RUNBINDABLE, P_UNBINDABLE, P_RSLAVE, P_SLAVE, P_RSHARED, P_SHARED, P_RPRIVATE, P_PRIVATE] <;> rfl)
    | (have last : i.val = 7 := by simp [lit8] at *; omega
       refine ⟨_, _, rfl, rfl, ?_⟩
       simp [last, propagation_word, PropagationWords, W, Bytes, P_RUNBINDABLE])

end VolspecCore
