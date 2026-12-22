# Changelog

## 0.1.1

README only: new opening lines at the top say what the repository is for, who would use it and its headline result, using only figures the README already gives. The code, the data, the results and the version string inside the package are unchanged.

## 0.1.0

First release. Before release <!--n:n_reads-->nine<!--/n--> independent reads found commands that got past the shell-aware parser (the README,
section "After the release reads", lists the classes and the labelled sets). The parser as it ran in the benchmark is
kept as `guards/legacy_v010`, and the parser after each of the first <!--n:n_kept_rounds-->eight<!--/n--> rounds of fixes as `guards/legacy_v011`
to `guards/<!--n:legacy_last-->legacy_v018<!--/n-->`, so that their recorded rows still replay; the shipped
parser is reported as separate rows. When a text the guard parses (the command, or a script inside it, also one that a
`$'...'` string decodes to) holds a backslash-newline, the command is decided on a reading with the pairs a quote tracker
joins and on a reading with the pairs removed, and the stricter answer wins. The README
calls the guard a check for ordinary mistakes, not a security boundary, and documents behaviour by a table of concrete inputs
generated from `src/guard_bench/behaviour_cases.py` (`guard-bench behaviour --markdown`). The shipped hook settings fail closed
(`onFailure`, `timeout` and `--on-uncertain block`).

* <!--n:n_guards_cap-->Three<!--/n--> guards over one corpus: regular expressions, a shell-aware parser (pinned
  tree-sitter bash grammar), and the parser with a model as a second opinion on the
  commands the parser marks uncertain.
* A labelled, synthetic corpus in <!--n:n_frozen_splits-->three<!--/n--> splits: development, held-out in-distribution
  (same generators, unseen cases) and held-out rephrased (the held-out block cases
  rewritten by a model, each rewrite checked by a second model), and <!--n:n_reads-->nine<!--/n--> labelled sets
  of commands that independent readers found after the benchmark was frozen. The counts in this file are derived like the
  README's and a test checks them.
* The benchmark: block recall by class, false-block rate on benign look-alikes,
  latency, and for the model-assisted guard the share sent to a model, its tokens and
  cost. The rephrased commands that got through are listed by technique.
* A PreToolUse hook wrapper for guard 2, a `demo` command, and a replay mode that
  reproduces every number from the recorded model replies without a network.
