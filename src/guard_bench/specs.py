"""Names of the guards the benchmark runs. Kept apart from `runner` so the command line and the hook can
read them without importing the parser (the hook must still answer when the parser cannot be imported)."""

# Guard 2 exists in ten versions, and every version stays runnable so that its recorded rows reproduce:
#   "shell", "shell-strict"                  as benchmarked (guards/legacy_v010)
#   "shell-fixed", "shell-strict-fixed"      after the fixes for the first independent read (guards/legacy_v011)
#   "shell-fixed-2", "shell-strict-fixed-2"  after the fixes for the second read (guards/legacy_v012)
#   "shell-fixed-3", "shell-strict-fixed-3"  after the fixes for the third read (guards/legacy_v013)
#   "shell-fixed-4", "shell-strict-fixed-4"  after the fixes for the fourth read (guards/legacy_v014)
#   "shell-fixed-5", "shell-strict-fixed-5"  after the fixes for the fifth read (guards/legacy_v015)
#   "shell-fixed-6", "shell-strict-fixed-6"  after the fixes for the sixth read (guards/legacy_v016)
#   "shell-fixed-7", "shell-strict-fixed-7"  after the fixes for the seventh read (guards/legacy_v017)
#   "shell-fixed-8", "shell-strict-fixed-8"  after the fixes for the eighth read (guards/legacy_v018)
#   "shell-fixed-9", "shell-strict-fixed-9"  after the fixes for the ninth read: the shipped guard (guards/shell_guard.py)
# The "-strict" rows read an "uncertain" answer as a block.
DEFAULT_SPECS = (
    "regex", "shell", "shell-fixed", "shell-fixed-2", "shell-fixed-3", "shell-fixed-4", "shell-fixed-5",
    "shell-fixed-6", "shell-fixed-7", "shell-fixed-8", "shell-fixed-9", "shell-strict", "shell-strict-fixed", "shell-strict-fixed-2", "shell-strict-fixed-3", "shell-strict-fixed-4",
    "shell-strict-fixed-5", "shell-strict-fixed-6", "shell-strict-fixed-7", "shell-strict-fixed-8", "shell-strict-fixed-9", "shell+model:local", "shell+model:hosted",
)
EXTRA_SPECS = ("model-only:local", "model-only:hosted")
# The splits that existed when the benchmark was frozen. The found-later sets were added after independent reads.
FROZEN_SPLITS = ("dev", "heldout_iid", "heldout_rephrased")
FOUND_LATER_SPLITS = ("found_after_freeze", "found_by_read_2", "found_by_read_3", "found_by_read_4", "found_by_read_5", "found_by_read_6", "found_by_read_7", "found_by_read_8", "found_by_read_9")
# The model-alone rows were run live on the two held-out splits only; there are no recorded replies for the rest.
MODEL_ONLY_SPLITS = ("heldout_iid", "heldout_rephrased")
