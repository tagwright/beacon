# beacon testing

How beacon `00.01.00` is tested, reported honestly. Every entry below is labeled
`proven`, `compile-only`, or `untested`, and the labels are meant literally.
Where a claim rests on a test, the test is named so you can run it and check.

beacon's core is routing, ingest, and signing: pure logic with no socket, which
is covered by invariant tests, cross-language golden vectors, and a signature
tamper matrix rather than a live harness. Its socket-watch layer is covered
through the production entrypoint with fault injected at the seam. Both are
present and green.

Tests run in the `golang:1.26` toolchain container, since there is no host Go.
`go build ./...`, `go vet ./...`, and `go test ./...` are all green as of this
writing.

## Level 1, the pure core (proven)

Tested by invariant over the input space, not a handful of examples.

- Ruleset grammar and the config codec: `internal/routing/grammar.go`,
  `internal/routing/match.go`. `TestStringOrListDecode` proves the scalar-or-list
  codec both ways. `TestUnknownKeyRejected` proves a stray match key (the
  `sevrity:` typo) fails closed. `TestMatchLabelsInvariants` and
  `TestTimeWindowInvariants` cover the label and time-of-day semantics
  exhaustively: absent key, empty-string value, start-inclusive and end-exclusive
  bounds, and midnight wrap. `TestParseTimeWindowErrors` rejects every malformed
  window.
- Config validation: `internal/config/config_test.go`. `TestFailClosedValidation`
  covers the unknown-key, missing-default, empty-`to`, invalid-timezone, and
  `start==end` cases. `TestDanglingReferenceFailsLoad`, `TestCycleFailsLoad`, and
  `TestFleetDefaultRequiredForEnabledPath` cover the reference, cycle, and
  fleet-default invariants. `TestDuplicateNameAcrossMapsFailsLoad` proves a name
  cannot be used by both a channel and a ruleset.
- Cycle detection and lint: `internal/routing/validate.go`. `TestDetectCycle`
  (including a default self-reference) and `TestUnreachableRules`.
- Retention arithmetic: `internal/history/history_test.go`. `TestMaxCountEviction`
  and `TestMaxAgeEviction` prove the store stays bounded by eviction.
- Label parsing: `internal/discovery/discovery_test.go`.
  `TestSeverityParsesWithAlias` and `TestRawLabelsPassthrough`.

## Level 2, the wiring, with fault injection (proven)

Driven through the real production entrypoint `Run(Deps)` in
`internal/daemon/daemon.go` with the shared
`github.com/tagwright/core/runtime/runtimetest` fake. A fault is injected rather
than a happy-path faked.

- `TestRunFanOutSpoolsOnlyFailedLeaf` (`internal/daemon/daemon_routing_test.go`)
  is the load-bearing fan-out test. A labeled container event routes through a
  ruleset fanning to two leaves, one leaf's delivery fails, and only the failed
  leaf spools and replays while the other is not re-sent. It exercises routing,
  fan-out, the per-leaf spool, and state through the pipeline end to end.
- `TestRunWritesHistoryUnconditionally` proves the history write happens after
  routing and before the suppression gates, so a suppressed repeat is still
  recorded.
- `TestRunAtLeastOnceThroughSeam` (`internal/daemon/daemon_test.go`) injects a
  delivery failure and proves the alert spools and is replayed, never dropped.
- The resolution pipeline: `internal/policy/resolution_test.go`.
  `TestRouterMatchesOnState`, `TestFastRecovery`, `TestOrphanResolveNotifies`,
  `TestNotifyOnResolvedOffDrops`, `TestRepeatAfterOverridesDedupWindow`, and
  `TestCorrelationOnceBeforeFanOut`.
- A container start reaching healthy is not a recovery:
  `internal/daemon/recovery_test.go`, through `Run(Deps)` with the real
  pipeline. `TestHealthyStartSendsNothing` and
  `TestStartPeriodFailuresThenHealthySendsNothing` prove a start sends no
  "recovered", and `TestDieThenFreshStartSendsNoRecovered` that a die and a
  fresh start do not either. `TestSawUnhealthyThenHealthyRecovers` proves an
  unhealthy beacon saw, then healthy, sends one, and
  `TestHealthLogRecoveryWithoutSeeingUnhealthy` that the health log alone can
  prove it. `TestHealthyInspectFailureSendsResolveAndWarns` proves an inspect
  failure sends the resolve and logs a WARN. The watch path's rule is pinned in
  `internal/watch/recovery_test.go` by `TestHealthLogShowsRecovery` (the run
  boundary included), `TestHealthyTransitionMarksNotRecovery` and
  `TestUnhealthyTransitionIsNeverMarked`, and the policy side in
  `internal/policy/notrecovery_test.go` by `TestNotRecoveryResolveDropped`,
  `TestNotRecoveryIgnoredOnFiring` and `TestFiringIsPerEvent`. A resolve
  without the mark still notifies, so `TestOrphanResolveNotifies` holds.
- What beacon saw survives a restart of beacon:
  `internal/daemon/restart_recovery_test.go` runs one beacon, stops it, and
  starts a fresh `Run(Deps)` and pipeline over the same history store.
  `TestRecoveryAfterBeaconRestartNotifies` proves a DOWN paged before the
  restart gets one "recovered" though the health log no longer shows the earlier
  pass, and `TestRecoveryAfterBeaconRestartPastDroppedResolve` that a dropped
  start resolve recorded before the unhealthy does not hide it.
  `TestRestartedBeaconStartWithResolvedHistorySendsNothing` and
  `TestRestartedBeaconDieThenStartSendsNothing` prove a resolved unhealthy and a
  die in the history still let a start send nothing. The rebuild is pinned in
  `internal/policy/rebuild_test.go` by `TestRebuildFromHistoryAfterRestart`,
  `TestHistoryRecordCarriesIncident`, `TestRebuildReadsLegacyRecords` (records
  written before they carried an incident key), `TestRecoveryEndsLegacyFiring`
  and `TestRebuildReadFailureWarns`, and the store's read in
  `internal/history/history_test.go` by `TestScanEmptyIsNotAnError` and
  `TestScanInOrderWithIncident`.
- A delivered resolve re-arms its incident: `internal/policy/rearm_test.go`.
  `TestDownAfterRecoveredDelivers` proves DOWN, RECOVERED, DOWN inside the
  default windows delivers all three, and
  `TestRepeatedDownsWithoutResolveStillDedup` that repeats with no resolve
  between them still dedup. `TestRecoveredRearmsEveryFiringLeaf`,
  `TestRecoveredDoesNotRearmOtherKeys`, `TestUndeliveredResolveDoesNotRearm`,
  and `TestRecoveredKeepsDigestCount` bound the clear: every leaf the firing
  reached, no other key, only a resolve that was delivered or spooled, and the
  digest still counts repeats suppressed before it.
- Ingest delivery is detached from the caller: `internal/ingest/detach_test.go`.
  `TestIngestCallerCancelDoesNotCancelDelivery` proves a caller that cancels
  mid-delivery does not cancel it, `TestIngestDeliveryHasOwnDeadline` that the
  delivery carries its own deadline, and `TestIngestDeliveryFailureAnswers502`
  that a waiting caller still hears of a loss. In
  `internal/policy/delivery_error_test.go`,
  `TestIngestCallerCancelLogsTransportError` drives a caller that gives up
  during the backoff through the handler and the real pipeline, and
  `TestDeliveryDeadlineLogsTransportError` proves the spool warning carries the
  transport's error, not the context error. `TestDeliveryDeadlineCoversInlineSchedule`
  pins the deadline to the in-line retry schedule.
- Failures that leave a trace: `TestFailedSpoolReplayIsLogged`
  (`internal/policy/replay_log_test.go`) proves a spooled alert whose replay
  delivery fails logs a WARN with the channel, the dedup key and the delivery
  error, and that a delivered replay stays quiet.
  `TestRestartLoopInspectFailureIsLogged` (`internal/watch/inspect_fault_test.go`)
  injects an Inspect fault on a start event and proves the skipped restart-loop
  check logs the container and the error.
- Delivery boundary: `internal/delivery/delivery_test.go`.
  `TestDeliverUnknownLeafErrors` proves an unknown leaf errors rather than
  silently falling back. `TestMinLevelSkipsBelowThreshold` proves the sanctioned
  post-routing level drop.
- Tooling, no socket: `internal/routing/tools/tools_test.go`.
  `TestExplainFromFlags`, `TestExplainFromStdinJSON`, `TestLintReportsWarnings`,
  `TestLintErrorsOnMissingDefault`, `TestReplayEvaluatesAtRecordedTime`,
  `TestReplayEmptyStoreErrors`, and `TestScaffoldLintsClean`.

## No-socket golden vectors and tamper matrix (proven)

The stand-in for a live harness on the signing and routing core.

- Gatus golden vectors: `internal/policy/gatus_golden_test.go`.
  `TestGatusGoldenVectors` pins the consumer-visible DOWN and RECOVERED Title,
  Body, Level, and Fields, proving the migration onto the resolution engine is
  unchanged at the delivery boundary.
- Signature tamper matrix: `internal/ingest/pillarb_test.go`.
  `TestPerAdapterAuthMatrix` proves each adapter verifies its own header and key
  and rejects a request signed for the wrong header or with the wrong key.
  `TestHMACNoKeyFailsClosed` proves an hmac adapter with no key fails closed.
  `TestContractServedForEachAdapter` proves native, gatus, and vikunja route and
  an unknown adapter is 404. The vikunja mapping is pinned by
  `TestVikunjaReminderFired`, `TestVikunjaTaskOverdue`, and
  `TestVikunjaTasksOverdueList`, and the replay guard by
  `TestReplayGuardReadsTopLevelTime`.

## Level 3, the label surface (proven)

A typo in a label turns a feature off without a word, so the accepted label
set is guarded as one set, each guard beside a committed negative fixture that
feeds the known violation and asserts it goes red.

- Every accepted suffix is read: `TestEverySuffixIsConsulted`
  (`internal/discovery/guard_test.go`) sets each suffix alone, under both
  prefixes, and asserts the parsed spec changes. `TestUnconsultedSuffixGuardGoesRed`
  plants a suffix nothing reads and asserts the guard names it.
- The docs list exactly what the code accepts: `TestLabelsDocListsExactlyTheAcceptedSet`
  compares the key and event tables in `docs/LABELS.md` with the accepted
  suffixes and events. `TestLabelsDocGuardGoesRed` feeds a doc with a renamed
  key, an extra key, an extra event and a renamed event.
- Every accepted event is acted on: `TestEveryAcceptedEventIsConsulted`
  (`internal/watch/label_typo_test.go`) drives each event through the watch path,
  once named in `beacon.on` and once in `beacon.exclude`.
  `TestUnconsultedEventGuardGoesRed` plants an event nothing raises.
- An unknown suffix or event name is reported: `TestProblemsUnknownSuffix`,
  `TestProblemsUnknownEvent` and `TestProblemsCleanLabelsReportNothing`
  (`internal/discovery/guard_test.go`) cover the detector.
  `TestUnknownLabelSuffixWarnsOncePerContainer`, `TestUnknownEventNameWarns` and
  `TestValidLabelsDoNotWarn` prove the watch path warns once per container,
  naming the container, the key and the value, and stays quiet on valid labels.

## Untested and debt

- **The live integration harness is `untested` in this build, and its absence is
  tracked Tier-B debt.** beacon is a Tier-B tool under the Testing Standard, for
  which the live harness is strongly preferred but its absence is a tracked debt
  rather than a release blocker (unlike a Tier-A trust anchor, where the harness
  is mandatory before beta). The harness would drive the shipped image against a
  real socket with a throwaway notifier and byte-compare a delivered alert; the
  tests above instead produce and check code against a fake runtime and golden
  vectors, and do not drive a live beacon, provision a live Vikunja webhook, or
  fire one. Because there is no harness, `test/integration/LAST-RUN` records
  `operator_run: none` (nothing operator-run to attest) and the self-hosted CI
  leg is a smoke test only. Standing up the harness is a separate, tracked build
  task, not a resting state, and it is the one honest gap a would-be operator
  should weigh.
- The Podman runtime leg is `compile-only`. The runtime adapter is core's, driven
  here through the shared fake, so the Docker and Podman legs share the tested
  path but only Docker is exercised against a runtime.
- The label-surface guard is built (see Level 3 below). The other Level-3 guard
  tests with committed negative fixtures (an SPDX-header guard, a
  no-`replace`-in-`go.mod` guard, a release-tag raw-ref guard) are not in this
  build.
