"""Unit tests for the deterministic Guanxi queue scaling model (#82)."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

BENCH_DIR = Path(__file__).resolve().parents[1]
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import queue_model as qm  # noqa: E402


class QueueModelTests(unittest.TestCase):
    def test_issue82_telemetry_arithmetic(self) -> None:
        res = qm.run_preset("telemetry_200_24h")
        self.assertEqual(res["data_kind"], "arithmetic_only")
        self.assertEqual(res["total_events"], 86_400_000)
        self.assertEqual(res["raw_bytes"], 88_473_600_000)
        self.assertAlmostEqual(res["raw_gib"], 82.3974609375, places=10)
        self.assertEqual(round(res["raw_gib"], 2), 82.40)

    def test_telemetry_metadata_and_compression_separated(self) -> None:
        res = qm.compute_telemetry_arithmetic(
            nodes=10,
            events_per_node_per_s=2,
            payload_bytes=1024,
            metadata_bytes=256,
            compression_ratio=4.0,
            duration_s=10,
        )
        self.assertEqual(res["total_events"], 200)
        self.assertEqual(res["raw_bytes"], 204_800)
        self.assertEqual(res["wire_bytes"], 256_000)
        self.assertEqual(res["compressed_bytes"], 64_000)

    def test_adr0007_sqlite_three_tx_capacity(self) -> None:
        cap = qm.sqlite_writer_capacity(
            tx_per_command=3.0,
            tx_fixed_ms=3.505,
            service_tx_per_s=1.0,
            batch_size=1,
            tx_per_item_ms=0.0,
        )
        self.assertEqual(cap["data_kind"], "modeled")
        self.assertAlmostEqual(cap["commands_per_s"], 94.768901569, places=6)
        self.assertEqual(round(cap["commands_per_s"], 1), 94.8)

    def test_pause_60s_drain_1200_exact_300s(self) -> None:
        res = qm.run_preset("pause_60s_drain_1200")
        self.assertEqual(res["data_kind"], "modeled")
        self.assertEqual(res["pause_recovery"]["backlog_at_pause_end_events"], 60_000)
        self.assertEqual(res["pause_recovery"]["drain_time_s"], 300)
        self.assertEqual(res["pause_recovery"]["recovery_status"], "drained")
        self.assertEqual(res["commands"]["backlog_end"], 0)
        self.assertEqual(res["commands"]["rejected_final"], 0)
        self.assertEqual(res["commands"]["silent_loss"], 0)
        self.assertEqual(res["commands"]["submitted_unique"], 360_000)
        self.assertEqual(res["commands"]["served"], 360_000)

    def test_pause_60s_hold_1000_constant_backlog(self) -> None:
        res = qm.run_preset("pause_60s_hold_1000")
        self.assertEqual(res["pause_recovery"]["backlog_at_pause_end_events"], 60_000)
        self.assertIsNone(res["pause_recovery"]["drain_time_s"])
        self.assertEqual(res["pause_recovery"]["recovery_status"], "backlog_steady")
        self.assertEqual(res["commands"]["backlog_end"], 60_000)
        self.assertEqual(res["commands"]["rejected_final"], 0)
        self.assertEqual(res["commands"]["served"], 300_000)

    def test_pause_60s_grow_900_hits_cap_and_overflows(self) -> None:
        res = qm.run_preset("pause_60s_grow_900")
        pr = res["pause_recovery"]
        cmd = res["commands"]
        self.assertEqual(pr["backlog_at_pause_end_events"], 60_000)
        self.assertIsNone(pr["drain_time_s"])
        self.assertEqual(pr["recovery_status"], "growing_to_cap")
        self.assertEqual(pr["time_to_cap_after_pause_s"], 400)
        self.assertEqual(pr["ticks_overflow_after_pause"], 40)
        self.assertEqual(cmd["submitted_unique"], 500_000)
        self.assertEqual(cmd["served"], 396_000)
        self.assertEqual(cmd["backlog_end"], 100_000)
        self.assertEqual(cmd["rejected_final"], 4_000)
        self.assertEqual(cmd["silent_loss"], 0)

    def test_adr0007_three_tx_backlog_growth_and_conservation(self) -> None:
        res = qm.run_preset("adr0007_three_tx_saturated")
        cmd = res["commands"]
        self.assertGreater(cmd["backlog_end"], 18_000)
        self.assertLess(cmd["backlog_end"], 19_500)
        self.assertEqual(
            cmd["submitted_unique"],
            cmd["served"] + cmd["backlog_end"] + cmd["rejected_final"] + cmd["in_retry_wait_end"],
        )

    def test_rate_retries_and_optional_analytics_eviction(self) -> None:
        cfg = qm.RateScenarioConfig(
            name="retry_and_eviction",
            regime="steady",
            nodes=10,
            command_rate_per_node_s=1.0,
            analytics_rate_per_node_s=0.0,
            command_payload_bytes=100,
            metadata_bytes=0,
            writer_tx_per_s=0.0,
            duration_s=3,
            queue_max_events=0,
            queue_max_bytes=0,
            max_retries=1,
            retry_backoff_s=1,
        )
        res = qm.simulate_rate_timeline(cfg)
        cmd = res["commands"]
        self.assertEqual(cmd["submitted_unique"], 30)
        self.assertEqual(cmd["retries_sent"], 20)
        self.assertEqual(cmd["total_attempts"], 50)
        self.assertEqual(cmd["rejected_final"], 20)
        self.assertEqual(cmd["in_retry_wait_end"], 10)
        self.assertEqual(res["bytes"]["wire_command_bytes_unique"], 3_000)
        self.assertEqual(res["bytes"]["wire_command_bytes_attempted"], 5_000)
        self.assertEqual(res["queue"]["peak_oldest_age_s"], 1)
        self.assertEqual(res["commands"]["oldest_age_end_s"], 1)
        self.assertEqual(res["queue"]["oldest_age_end_s"], 1)

        retry_age_cfg = qm.RateScenarioConfig(
            name="retry_age_long_backoff",
            regime="steady",
            nodes=10,
            command_rate_per_node_s=1.0,
            writer_tx_per_s=0.0,
            duration_s=3,
            queue_max_events=0,
            queue_max_bytes=0,
            max_retries=1,
            retry_backoff_s=5,
        )
        retry_age_res = qm.simulate_rate_timeline(retry_age_cfg)
        self.assertEqual(retry_age_res["commands"]["in_retry_wait_end"], 30)
        self.assertEqual(retry_age_res["queue"]["peak_oldest_age_s"], 3)
        self.assertEqual(retry_age_res["commands"]["oldest_age_end_s"], 3)
        self.assertEqual(retry_age_res["queue"]["oldest_age_end_s"], 3)

        # Retry re-entering cmd_queue keeps its origin_tick age.
        requeued_retry_cfg = qm.RateScenarioConfig(
            name="retry_keeps_origin_in_cmd_queue",
            regime="sync_burst",
            burst_period_s=10,
            burst_duration_s=1,
            nodes=1,
            command_rate_per_node_s=0.3,
            writer_tx_per_s=1.0,
            queue_max_events=1,
            pause_start_s=5,
            pause_duration_s=2,
            max_retries=1,
            retry_backoff_s=5,
            duration_s=7,
        )
        requeued_res = qm.simulate_rate_timeline(requeued_retry_cfg)
        self.assertEqual(requeued_res["commands"]["retries_sent"], 1)
        self.assertEqual(requeued_res["commands"]["backlog_end"], 1)
        self.assertEqual(requeued_res["commands"]["in_retry_wait_end"], 0)
        self.assertEqual(requeued_res["commands"]["oldest_age_end_s"], 7)
        self.assertEqual(requeued_res["queue"]["oldest_age_end_s"], 7)
        self.assertEqual(requeued_res["queue"]["peak_oldest_age_s"], 7)

        # Retry placed behind a newer queued command still drives oldest age.
        behind_fresh_cfg = qm.RateScenarioConfig(
            name="retry_behind_fresh_in_cmd_queue",
            regime="sync_burst",
            burst_period_s=5,
            burst_duration_s=1,
            nodes=1,
            command_rate_per_node_s=0.8,
            writer_tx_per_s=1.0,
            queue_max_events=2,
            pause_start_s=5,
            pause_duration_s=1,
            max_retries=1,
            retry_backoff_s=6,
            duration_s=7,
        )
        behind_res = qm.simulate_rate_timeline(behind_fresh_cfg)
        self.assertEqual(behind_res["commands"]["retries_sent"], 1)
        self.assertEqual(behind_res["commands"]["served"], 4)
        self.assertEqual(behind_res["commands"]["backlog_end"], 2)
        self.assertEqual(behind_res["commands"]["in_retry_wait_end"], 2)
        self.assertEqual(behind_res["commands"]["oldest_age_end_s"], 7)
        self.assertEqual(behind_res["queue"]["peak_oldest_age_s"], 7)

        # Verify byte cap and optional drop accounting on pure analytics pause.
        mix_cfg = qm.RateScenarioConfig(
            name="ana_byte_cap_pause",
            regime="pause_recovery",
            nodes=1,
            command_rate_per_node_s=0.0,
            analytics_rate_per_node_s=5.0,
            command_payload_bytes=100,
            analytics_payload_bytes=100,
            writer_tx_per_s=0.0,
            duration_s=2,
            pause_start_s=0,
            pause_duration_s=2,
            queue_max_events=5,
            queue_max_bytes=500,
            drop_analytics_on_overflow=True,
        )
        mix_res = qm.simulate_rate_timeline(mix_cfg)
        self.assertEqual(mix_res["analytics"]["submitted_unique"], 10)
        self.assertEqual(mix_res["analytics"]["backlog_end"], 5)
        self.assertEqual(mix_res["analytics"]["dropped_optional"], 5)

    def test_rate_pause_drained_unaffected_by_late_unrelated_overflow(self) -> None:
        cfg = qm.RateScenarioConfig(
            name="clean_drain_then_late_ana_drop",
            regime="sync_burst",
            burst_period_s=20,
            burst_duration_s=1,
            nodes=1,
            command_rate_per_node_s=0.0,
            analytics_rate_per_node_s=0.275,
            writer_tx_per_s=0.5,
            analytics_tx_per_event=1.0,
            queue_max_events=5,
            queue_max_bytes=100_000,
            drop_analytics_on_overflow=True,
            pause_start_s=0,
            pause_duration_s=1,
            duration_s=21,
        )
        res = qm.simulate_rate_timeline(cfg)
        self.assertEqual(res["pause_recovery"]["backlog_at_pause_end_events"], 5)
        self.assertEqual(res["pause_recovery"]["drain_time_s"], 10)
        self.assertEqual(res["pause_recovery"]["ticks_overflow_after_pause"], 0)
        self.assertIsNone(res["pause_recovery"]["time_to_cap_after_pause_s"])
        self.assertEqual(res["pause_recovery"]["recovery_status"], "drained")
        self.assertEqual(res["analytics"]["submitted_unique"], 11)
        self.assertEqual(res["analytics"]["served"], 5)
        self.assertEqual(res["analytics"]["backlog_end"], 5)
        self.assertEqual(res["analytics"]["dropped_optional"], 1)

    def test_rate_pause_recovery_retries_and_overflow_status(self) -> None:
        # Pending retries count in pause-end backlog and recovery_status.
        grow_retry_cfg = qm.RateScenarioConfig(
            name="pause_retry_wait_growing",
            regime="pause_recovery",
            nodes=10,
            command_rate_per_node_s=1.0,
            command_payload_bytes=100,
            writer_tx_per_s=10.0,
            recovery_tx_per_s=8.0,
            queue_max_events=10,
            queue_max_bytes=100_000,
            pause_start_s=0,
            pause_duration_s=2,
            max_retries=1,
            retry_backoff_s=10,
            duration_s=5,
        )
        grow_res = qm.simulate_rate_timeline(grow_retry_cfg)
        self.assertEqual(grow_res["pause_recovery"]["backlog_at_pause_end_events"], 20)
        self.assertEqual(grow_res["pause_recovery"]["backlog_at_pause_end_bytes"], 2_000)
        self.assertEqual(grow_res["queue"]["backlog_end_events"], 10)
        self.assertEqual(grow_res["commands"]["submitted_unique"], 50)
        self.assertEqual(grow_res["commands"]["served"], 24)
        self.assertEqual(grow_res["commands"]["backlog_end"], 10)
        self.assertEqual(grow_res["commands"]["in_retry_wait_end"], 16)
        self.assertEqual(grow_res["commands"]["rejected_final"], 0)
        self.assertIsNone(grow_res["pause_recovery"]["drain_time_s"])
        self.assertEqual(grow_res["pause_recovery"]["recovery_status"], "growing_to_cap")

        # Equal pending count at cap with ongoing final rejections is not backlog_steady.
        shed_retry_cfg = qm.RateScenarioConfig(
            name="pause_retry_capped_shedding",
            regime="pause_recovery",
            nodes=10,
            command_rate_per_node_s=1.0,
            writer_tx_per_s=10.0,
            recovery_tx_per_s=8.0,
            queue_max_events=10,
            queue_max_bytes=100_000,
            pause_start_s=0,
            pause_duration_s=2,
            max_retries=1,
            retry_backoff_s=1,
            duration_s=5,
        )
        shed_res = qm.simulate_rate_timeline(shed_retry_cfg)
        self.assertEqual(shed_res["pause_recovery"]["backlog_at_pause_end_events"], 20)
        self.assertEqual(shed_res["commands"]["submitted_unique"], 50)
        self.assertEqual(shed_res["commands"]["served"], 24)
        self.assertEqual(shed_res["commands"]["backlog_end"], 10)
        self.assertEqual(shed_res["commands"]["in_retry_wait_end"], 10)
        self.assertEqual(shed_res["commands"]["rejected_final"], 6)
        self.assertIsNone(shed_res["pause_recovery"]["drain_time_s"])
        self.assertEqual(shed_res["pause_recovery"]["recovery_status"], "growing_to_cap")

        # A transient overflow burst followed by real decrease reports draining.
        transient_cfg = qm.RateScenarioConfig(
            name="transient_overflow_then_draining",
            regime="sync_burst",
            burst_period_s=2,
            burst_duration_s=1,
            nodes=1,
            command_rate_per_node_s=3.0,
            writer_tx_per_s=2.0,
            queue_max_events=6,
            queue_max_bytes=100_000,
            pause_start_s=0,
            pause_duration_s=2,
            duration_s=4,
        )
        trans_res = qm.simulate_rate_timeline(transient_cfg)
        self.assertEqual(trans_res["pause_recovery"]["backlog_at_pause_end_events"], 6)
        self.assertEqual(trans_res["pause_recovery"]["ticks_overflow_after_pause"], 1)
        self.assertEqual(trans_res["pause_recovery"]["time_to_cap_after_pause_s"], 0)
        self.assertEqual(trans_res["commands"]["submitted_unique"], 12)
        self.assertEqual(trans_res["commands"]["served"], 4)
        self.assertEqual(trans_res["commands"]["backlog_end"], 4)
        self.assertEqual(trans_res["commands"]["rejected_final"], 4)
        self.assertIsNone(trans_res["pause_recovery"]["drain_time_s"])
        self.assertEqual(trans_res["pause_recovery"]["recovery_status"], "draining")

        # Empty queue with waiting retry is not drained until retry executes.
        drain_retry_cfg = qm.RateScenarioConfig(
            name="pause_drain_waits_for_retry",
            regime="pause_recovery",
            nodes=1,
            command_rate_per_node_s=1.0,
            writer_tx_per_s=1.0,
            recovery_tx_per_s=2.0,
            queue_max_events=1,
            queue_max_bytes=100_000,
            pause_start_s=0,
            pause_duration_s=2,
            max_retries=1,
            retry_backoff_s=3,
            duration_s=6,
        )
        drain_res = qm.simulate_rate_timeline(drain_retry_cfg)
        self.assertEqual(drain_res["pause_recovery"]["backlog_at_pause_end_events"], 2)
        self.assertEqual(drain_res["pause_recovery"]["drain_time_s"], 3)
        self.assertEqual(drain_res["pause_recovery"]["recovery_status"], "drained")
        self.assertEqual(drain_res["commands"]["submitted_unique"], 6)
        self.assertEqual(drain_res["commands"]["served"], 6)
        self.assertEqual(drain_res["commands"]["retries_sent"], 1)
        self.assertEqual(drain_res["commands"]["in_retry_wait_end"], 0)

        # Oldest origin tick (attempt 2 from t=0) beats newer attempt 1 from t=2 at t=3.
        order_cfg = qm.RateScenarioConfig(
            name="retry_oldest_origin_first",
            regime="sync_burst",
            burst_period_s=2,
            burst_duration_s=1,
            nodes=1,
            command_rate_per_node_s=0.5,
            writer_tx_per_s=1.0,
            queue_max_events=0,
            queue_max_bytes=100_000,
            pause_start_s=0,
            pause_duration_s=3,
            max_retries=2,
            retry_backoff_s=1,
            duration_s=4,
        )
        order_res = qm.simulate_rate_timeline(order_cfg)
        self.assertEqual(order_res["commands"]["submitted_unique"], 2)
        self.assertEqual(order_res["commands"]["served"], 1)
        self.assertEqual(order_res["commands"]["retries_sent"], 3)
        self.assertEqual(order_res["commands"]["rejected_final"], 0)
        self.assertEqual(order_res["commands"]["in_retry_wait_end"], 1)
        self.assertEqual(order_res["commands"]["oldest_age_end_s"], 2)

    def test_cohort_analytics_retry_does_not_preempt_fresh_command(self) -> None:
        events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0, event_class="analytics", droppable=True),
            qm.CohortEventSpec(event_id=1, submit_ms=0.0, event_class="command"),
            qm.CohortEventSpec(event_id=2, submit_ms=10.0, event_class="command"),
        ]
        cfg = qm.EventCohortConfig(
            name="cmd_beats_ana_retry",
            service_time_ms=10.0,
            workers=1,
            queue_max_events=0,
            deadline_ms=50.0,
            cutoff_ms=100.0,
            max_retries=1,
            retry_backoff_ms=10.0,
            drop_analytics_on_overflow=False,
        )
        res = qm.simulate_event_cohort(events, cfg, include_per_event=True)
        self.assertEqual(res["per_event_outcomes"]["0"], "rejected_overflow")
        self.assertEqual(res["per_event_outcomes"]["1"], "acked_timely")
        self.assertEqual(res["per_event_outcomes"]["2"], "acked_timely")
        self.assertEqual(res["outcomes"]["acked_timely"], 2)
        self.assertEqual(res["outcomes"]["rejected_overflow"], 1)
        self.assertEqual(res["stages_overlapping"]["retries_sent"], 1)

    def test_cohort_pause_wakeup_without_other_arrivals(self) -> None:
        cfg = qm.EventCohortConfig(
            name="pause_wakeup",
            service_time_ms=10.0,
            workers=1,
            queue_max_events=4,
            deadline_ms=50.0,
            cutoff_ms=100.0,
            pause_windows_ms=((0.0, 5.0),),
        )
        res = qm.simulate_event_cohort([qm.CohortEventSpec(event_id=0, submit_ms=1.0)], cfg)
        self.assertEqual(res["outcomes"]["acked_timely"], 1)
        self.assertAlmostEqual(res["latency_acked_total"]["max_ms"], 14.0, places=3)
        self.assertAlmostEqual(res["queue_wait_started"]["max_ms"], 4.0, places=3)

    def test_cohort_steady_vs_sync_burst_exact_outcomes(self) -> None:
        res = qm.run_preset("cohort_steady_vs_sync_burst")
        steady = res["steady"]
        burst = res["sync_burst"]

        self.assertEqual(steady["submitted_events"], 100)
        self.assertEqual(steady["outcomes"]["acked_timely"], 100)
        self.assertEqual(steady["budget_and_loss"]["not_timely_count"], 0)
        self.assertEqual(steady["latency_acked_total"]["denominator"], 100)
        self.assertAlmostEqual(steady["latency_acked_total"]["max_ms"], 3.505, places=3)

        self.assertEqual(burst["submitted_events"], 100)
        self.assertEqual(sum(burst["outcomes"].values()), 100)
        self.assertEqual(burst["outcomes"]["acked_timely"], 5)
        self.assertEqual(burst["outcomes"]["acked_late"], 1)
        self.assertEqual(burst["outcomes"]["expired_in_queue"], 45)
        self.assertEqual(burst["outcomes"]["rejected_overflow"], 49)
        self.assertEqual(burst["outcomes"]["waiting"], 0)
        self.assertEqual(burst["outcomes"]["lost_optional_drop"], 0)
        self.assertEqual(burst["outcomes"]["lost_volatile_crash"], 0)
        self.assertEqual(burst["outcomes"]["error_unknown"], 0)
        self.assertEqual(burst["outcome_groups"]["confirmation"], 6)
        self.assertEqual(burst["outcome_groups"]["rejection"], 94)
        self.assertEqual(burst["budget_and_loss"]["not_timely_count"], 95)
        self.assertEqual(burst["budget_and_loss"]["not_timely_denominator"], 100)
        self.assertEqual(burst["latency_acked_total"]["denominator"], 6)
        self.assertAlmostEqual(burst["latency_acked_total"]["max_ms"], 21.030, places=3)
        self.assertEqual(burst["budget_and_loss"]["duplicate_effects"], 0)

    def test_cohort_waiting_crash_unknown_ack_and_duplicates(self) -> None:
        # 1. Waiting events at cutoff when expire_in_queue is False.
        events = qm.generate_sync_burst_events(count=5, burst_at_ms=0.0)
        cfg_wait = qm.EventCohortConfig(
            name="waiting_at_cutoff",
            service_time_ms=10.0,
            queue_max_events=10,
            deadline_ms=25.0,
            cutoff_ms=25.0,
            expire_in_queue=False,
        )
        res_wait = qm.simulate_event_cohort(events, cfg_wait, include_per_event=True)
        self.assertEqual(res_wait["outcomes"]["acked_timely"], 2)
        self.assertEqual(res_wait["outcomes"]["waiting"], 3)
        self.assertEqual(sum(res_wait["outcomes"].values()), 5)
        self.assertEqual(len(res_wait["per_event_outcomes"]), 5)
        self.assertAlmostEqual(res_wait["budget_and_loss"]["oldest_remaining_age_ms"], 25.0, places=3)

        # 2. Volatile crash wipes queued pre-COMMIT events, marks in-flight unknown, keeps committed.
        cfg_crash = qm.EventCohortConfig(
            name="volatile_crash",
            service_time_ms=10.0,
            queue_max_events=10,
            deadline_ms=100.0,
            cutoff_ms=100.0,
            crash_at_ms=15.0,
        )
        res_crash = qm.simulate_event_cohort(events, cfg_crash)
        self.assertEqual(res_crash["outcomes"]["acked_timely"], 1)
        self.assertEqual(res_crash["outcomes"]["error_unknown"], 1)
        self.assertEqual(res_crash["outcomes"]["lost_volatile_crash"], 3)
        self.assertEqual(res_crash["budget_and_loss"]["unknown_reservations_held"], 1)
        self.assertEqual(sum(res_crash["outcomes"].values()), 5)

        # 3. Lost ACK safe mode: holds reservation, zero duplicates.
        cfg_safe = qm.EventCohortConfig(
            name="unknown_ack_safe",
            service_time_ms=5.0,
            deadline_ms=50.0,
            cutoff_ms=50.0,
            max_retries=1,
            retry_backoff_ms=5.0,
            unknown_ack_event_ids=frozenset({0}),
            unsafe_retry_without_dedup=False,
        )
        res_safe = qm.simulate_event_cohort([qm.CohortEventSpec(event_id=0, submit_ms=0.0)], cfg_safe)
        self.assertEqual(res_safe["outcomes"]["error_unknown"], 1)
        self.assertEqual(res_safe["stages_overlapping"]["committed"], 1)
        self.assertEqual(res_safe["stages_overlapping"]["acked"], 0)
        self.assertEqual(res_safe["budget_and_loss"]["applied_effect_events"], 1)
        self.assertEqual(res_safe["budget_and_loss"]["duplicate_effects"], 0)
        self.assertEqual(res_safe["budget_and_loss"]["unknown_reservations_held"], 1)

        # 4. Unsafe retry without dedup reproduces ADR-0007 double effect.
        cfg_unsafe = qm.EventCohortConfig(
            name="unknown_ack_unsafe",
            service_time_ms=5.0,
            deadline_ms=50.0,
            cutoff_ms=50.0,
            max_retries=1,
            retry_backoff_ms=5.0,
            unknown_ack_event_ids=frozenset({0}),
            unsafe_retry_without_dedup=True,
        )
        res_unsafe = qm.simulate_event_cohort([qm.CohortEventSpec(event_id=0, submit_ms=0.0)], cfg_unsafe)
        self.assertEqual(res_unsafe["outcomes"]["acked_timely"], 1)
        self.assertEqual(res_unsafe["stages_overlapping"]["committed"], 2)
        self.assertEqual(res_unsafe["stages_overlapping"]["acked"], 1)
        self.assertEqual(res_unsafe["budget_and_loss"]["applied_effect_events"], 1)
        self.assertEqual(res_unsafe["budget_and_loss"]["duplicate_effects"], 1)

        # 5. Unsafe retry with backoff >= deadline never hides committed effect as expired_in_queue.
        cfg_unsafe_exp = qm.EventCohortConfig(
            name="unknown_ack_unsafe_expired_retry",
            service_time_ms=5.0,
            deadline_ms=10.0,
            cutoff_ms=50.0,
            max_retries=1,
            retry_backoff_ms=10.0,
            unknown_ack_event_ids=frozenset({0}),
            unsafe_retry_without_dedup=True,
            expire_in_queue=True,
        )
        res_unsafe_exp = qm.simulate_event_cohort([qm.CohortEventSpec(event_id=0, submit_ms=0.0)], cfg_unsafe_exp)
        self.assertEqual(res_unsafe_exp["outcomes"]["error_unknown"], 1)
        self.assertEqual(res_unsafe_exp["outcomes"]["expired_in_queue"], 0)
        self.assertEqual(res_unsafe_exp["stages_overlapping"]["committed"], 1)
        self.assertEqual(res_unsafe_exp["stages_overlapping"]["acked"], 0)
        self.assertEqual(res_unsafe_exp["budget_and_loss"]["applied_effect_events"], 1)
        self.assertEqual(res_unsafe_exp["budget_and_loss"]["unknown_reservations_held"], 1)

        # 6. Unsafe retry cut off before retry arrival keeps error_unknown (not waiting).
        cfg_unsafe_cutoff = qm.EventCohortConfig(
            name="unknown_ack_unsafe_cutoff_before_retry",
            service_time_ms=5.0,
            deadline_ms=10.0,
            cutoff_ms=12.0,
            max_retries=1,
            retry_backoff_ms=10.0,
            unknown_ack_event_ids=frozenset({0}),
            unsafe_retry_without_dedup=True,
            expire_in_queue=True,
        )
        res_unsafe_cutoff = qm.simulate_event_cohort([qm.CohortEventSpec(event_id=0, submit_ms=0.0)], cfg_unsafe_cutoff)
        self.assertEqual(res_unsafe_cutoff["outcomes"]["error_unknown"], 1)
        self.assertEqual(res_unsafe_cutoff["outcomes"]["waiting"], 0)
        self.assertEqual(res_unsafe_cutoff["stages_overlapping"]["committed"], 1)
        self.assertEqual(res_unsafe_cutoff["stages_overlapping"]["acked"], 0)
        self.assertEqual(res_unsafe_cutoff["budget_and_loss"]["applied_effect_events"], 1)
        self.assertEqual(res_unsafe_cutoff["budget_and_loss"]["unknown_reservations_held"], 1)

        # 7. Unsafe retry overflowing full queue never hides committed effect as rejected_overflow.
        overflow_events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0, tx_count=1),
            qm.CohortEventSpec(event_id=1, submit_ms=5.0, tx_count=2),
        ]
        cfg_unsafe_ovf = qm.EventCohortConfig(
            name="unknown_ack_unsafe_retry_overflow",
            service_time_ms=5.0,
            workers=1,
            queue_max_events=0,
            deadline_ms=50.0,
            cutoff_ms=60.0,
            max_retries=1,
            retry_backoff_ms=5.0,
            unknown_ack_event_ids=frozenset({0}),
            unsafe_retry_without_dedup=True,
        )
        res_unsafe_ovf = qm.simulate_event_cohort(overflow_events, cfg_unsafe_ovf, include_per_event=True)
        self.assertEqual(res_unsafe_ovf["per_event_outcomes"]["0"], "error_unknown")
        self.assertEqual(res_unsafe_ovf["per_event_outcomes"]["1"], "acked_timely")
        self.assertEqual(res_unsafe_ovf["outcomes"]["rejected_overflow"], 0)
        self.assertEqual(res_unsafe_ovf["stages_overlapping"]["committed"], 2)
        self.assertEqual(res_unsafe_ovf["stages_overlapping"]["acked"], 1)
        self.assertEqual(res_unsafe_ovf["budget_and_loss"]["applied_effect_events"], 2)
        self.assertEqual(res_unsafe_ovf["budget_and_loss"]["unknown_reservations_held"], 1)

    def test_cohort_command_evicts_droppable_analytics(self) -> None:
        events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0, event_class="analytics", payload_bytes=100, droppable=True),
            qm.CohortEventSpec(event_id=1, submit_ms=0.0, event_class="analytics", payload_bytes=100, droppable=True),
            qm.CohortEventSpec(event_id=2, submit_ms=0.0, event_class="analytics", payload_bytes=100, droppable=True),
            qm.CohortEventSpec(event_id=3, submit_ms=1.0, event_class="command", payload_bytes=100),
        ]
        cfg = qm.EventCohortConfig(
            name="evict_ana",
            service_time_ms=10.0,
            queue_max_events=2,
            queue_max_bytes=200,
            deadline_ms=50.0,
            cutoff_ms=60.0,
            drop_analytics_on_overflow=True,
        )
        res = qm.simulate_event_cohort(events, cfg, include_per_event=True)
        # ev 0 runs in worker, ev 1 & ev 2 occupy queue; ev 3 (command) evicts ev 2.
        self.assertEqual(res["per_event_outcomes"]["2"], "lost_optional_drop")
        self.assertEqual(res["per_event_outcomes"]["3"], "acked_timely")
        self.assertEqual(res["outcomes"]["lost_optional_drop"], 1)
        self.assertEqual(res["outcomes"]["acked_timely"], 3)

    def test_cohort_purges_expired_before_arrival_and_crash_analytics_no_reservation(self) -> None:
        # Expired ev 1 must be purged before ev 2 arrives at t=20 so worker does not sit idle.
        events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0),
            qm.CohortEventSpec(event_id=1, submit_ms=0.0),
            qm.CohortEventSpec(event_id=2, submit_ms=20.0),
        ]
        cfg = qm.EventCohortConfig(
            name="purge_expired_before_arrival",
            service_time_ms=20.0,
            workers=1,
            queue_max_events=1,
            deadline_ms=10.0,
            cutoff_ms=40.0,
            expire_in_queue=True,
        )
        res = qm.simulate_event_cohort(events, cfg, include_per_event=True)
        self.assertEqual(
            res["per_event_outcomes"],
            {"0": "acked_late", "1": "expired_in_queue", "2": "acked_late"},
        )
        self.assertEqual(res["outcomes"]["rejected_overflow"], 0)
        self.assertEqual(res["stages_overlapping"]["started"], 2)
        self.assertEqual(res["stages_overlapping"]["committed"], 2)
        self.assertEqual(res["stages_overlapping"]["acked"], 2)

        # In-flight droppable analytics at crash is error_unknown without holding a reservation.
        crash_events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0, event_class="command"),
            qm.CohortEventSpec(event_id=1, submit_ms=0.0, event_class="analytics", droppable=True),
            qm.CohortEventSpec(event_id=2, submit_ms=0.0, event_class="analytics", droppable=True),
        ]
        crash_cfg = qm.EventCohortConfig(
            name="crash_droppable_inflight",
            service_time_ms=10.0,
            workers=2,
            queue_max_events=2,
            deadline_ms=50.0,
            cutoff_ms=50.0,
            crash_at_ms=5.0,
        )
        crash_res = qm.simulate_event_cohort(crash_events, crash_cfg, include_per_event=True)
        self.assertEqual(
            crash_res["per_event_outcomes"],
            {"0": "error_unknown", "1": "error_unknown", "2": "lost_volatile_crash"},
        )
        self.assertEqual(crash_res["outcomes"]["error_unknown"], 2)
        self.assertEqual(crash_res["outcomes"]["lost_volatile_crash"], 1)
        self.assertEqual(crash_res["budget_and_loss"]["unknown_reservations_held"], 1)

    def test_cohort_boundary_slot_release_and_sub_us_deadline(self) -> None:
        # Worker completing at 10.0 ms dispatches queued ev 1 first, freeing its slot for ev 2.
        events = [
            qm.CohortEventSpec(event_id=0, submit_ms=0.0),
            qm.CohortEventSpec(event_id=1, submit_ms=1.0),
            qm.CohortEventSpec(event_id=2, submit_ms=10.0),
        ]
        cfg = qm.EventCohortConfig(
            name="boundary_slot_release",
            service_time_ms=10.0,
            workers=1,
            queue_max_events=1,
            deadline_ms=50.0,
            cutoff_ms=100.0,
        )
        res = qm.simulate_event_cohort(events, cfg, include_per_event=True)
        self.assertEqual(
            res["per_event_outcomes"],
            {"0": "acked_timely", "1": "acked_timely", "2": "acked_timely"},
        )
        self.assertEqual(res["outcomes"]["rejected_overflow"], 0)
        self.assertEqual(res["budget_and_loss"]["peak_queue_events"], 1)
        self.assertAlmostEqual(res["queue_wait_started"]["max_ms"], 10.0, places=3)
        self.assertAlmostEqual(res["latency_acked_total"]["max_ms"], 20.0, places=3)

        # Sub-microsecond deadline and post-rounding cutoff bounds fail explicitly.
        with self.assertRaisesRegex(ValueError, "deadline_ms rounds to 0 us"):
            qm.simulate_event_cohort(
                [qm.CohortEventSpec(event_id=0, submit_ms=0.0)],
                qm.EventCohortConfig(
                    name="sub_us_deadline",
                    service_time_ms=1.0,
                    deadline_ms=0.0004,
                    cutoff_ms=1.0,
                ),
            )
        with self.assertRaisesRegex(ValueError, "rounded last deadline"):
            qm.simulate_event_cohort(
                [qm.CohortEventSpec(event_id=0, submit_ms=0.0006)],
                qm.EventCohortConfig(
                    name="sub_us_cutoff",
                    service_time_ms=1.0,
                    deadline_ms=0.0006,
                    cutoff_ms=0.0014,
                ),
            )

    def test_nearest_rank_percentile_exact_and_empty(self) -> None:
        self.assertIsNone(qm.nearest_rank_percentile([], 95))
        data_20 = list(range(1, 21))
        self.assertEqual(qm.nearest_rank_percentile(data_20, 50), 10)
        self.assertEqual(qm.nearest_rank_percentile(data_20, 95), 19)
        self.assertEqual(qm.nearest_rank_percentile(data_20, 99), 20)
        data_100 = list(range(1, 101))
        self.assertEqual(qm.nearest_rank_percentile(data_100, 95), 95)
        self.assertEqual(qm.nearest_rank_percentile(data_100, 99), 99)

    def test_storage_decision_never_uses_device_count_alone(self) -> None:
        sharded = qm.compare_storage_options(
            device_count=1000,
            owner_count=1000,
            shared_mutable_set=False,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
        )
        self.assertFalse(sharded["device_count_is_threshold"])
        self.assertEqual(sharded["verdict"], "shard_owners_first")
        self.assertEqual(sharded["data_kind"], "modeled")
        self.assertEqual(sharded["options"]["local_batched_sqlcipher"]["data_kind"], "measured")
        self.assertEqual(sharded["options"]["sharded_by_owner"]["data_kind"], "modeled")

        single_owner = qm.compare_storage_options(
            device_count=10,
            owner_count=1,
            shared_mutable_set=False,
            required_cmd_tx_per_s=150.0,
            tx_per_command=3.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
        )
        self.assertEqual(single_owner["data_kind"], "measured")
        self.assertEqual(single_owner["options"]["sharded_by_owner"]["data_kind"], "measured")
        self.assertEqual(single_owner["verdict"], "local_sufficient")

        unmeasured = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=None,
            bottleneck_is_storage=True,
        )
        self.assertEqual(unmeasured["verdict"], "measure_first")

        unmeasured_batch = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=10_000.0,
            measured_tx_fixed_ms=3.505,
            measured_tx_per_item_ms=None,
            batch_size=128,
            bottleneck_is_storage=True,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(unmeasured_batch["data_kind"], "modeled")
        self.assertEqual(unmeasured_batch["verdict"], "measure_first")

        measured_batch = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=10_000.0,
            measured_tx_fixed_ms=3.505,
            measured_tx_per_item_ms=0.05,
            batch_size=128,
            bottleneck_is_storage=True,
        )
        self.assertEqual(measured_batch["data_kind"], "measured")

        unisolated_q2 = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=None,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(unisolated_q2["verdict"], "measure_first")

        unisolated_q2_ample = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=150.0,
            tx_per_command=3.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=None,
        )
        self.assertEqual(unisolated_q2_ample["verdict"], "measure_first")

        with self.assertRaises(ValueError):
            qm.compare_storage_options(
                device_count=50,
                owner_count=1,
                shared_mutable_set=True,
                required_cmd_tx_per_s=500.0,
                measured_tx_fixed_ms=3.505,
                headroom_target=0.5,
                bottleneck_is_storage=True,
            )

        exact_headroom = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=200.0,
            tx_per_command=3.0,
            measured_tx_fixed_ms=3.505,
            headroom_target=1.0,
            bottleneck_is_storage=True,
        )
        self.assertEqual(exact_headroom["verdict"], "local_sufficient")

        external_bottleneck = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=False,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(external_bottleneck["verdict"], "bottleneck_outside_storage")

        needs_plan = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=False,
            human_l4_approved=True,
        )
        self.assertEqual(needs_plan["verdict"], "server_db_candidate_needs_migration_plan")

        no_l4 = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=True,
            human_l4_approved=False,
        )
        self.assertEqual(no_l4["verdict"], "server_db_candidate_needs_migration_plan")

        # tx/s vs commands/s: 284.31 tx/s (94.77 cmd/s at 3 tx/cmd) vs 200 tx/s => measure_first (1.42x < 1.5x).
        tx_unit_borderline = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=200.0,
            tx_per_command=3.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(tx_unit_borderline["verdict"], "measure_first")
        self.assertAlmostEqual(
            tx_unit_borderline["options"]["local_batched_sqlcipher"]["cmd_tx_per_s"],
            284.3067047,
            places=5,
        )
        self.assertAlmostEqual(
            tx_unit_borderline["options"]["local_batched_sqlcipher"]["commands_per_s"],
            94.7689016,
            places=5,
        )

        tx_unit_sufficient = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=150.0,
            tx_per_command=3.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
        )
        self.assertEqual(tx_unit_sufficient["verdict"], "local_sufficient")

        justified = qm.compare_storage_options(
            device_count=50,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(justified["verdict"], "server_db_justified_for_shared_set")

        # Shared mutable set with owner_count > 1 must never select shard_owners_first.
        shared_many_owners = qm.compare_storage_options(
            device_count=1000,
            owner_count=1000,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=False,
            human_l4_approved=False,
        )
        self.assertEqual(shared_many_owners["data_kind"], "measured")
        self.assertFalse(shared_many_owners["options"]["sharded_by_owner"]["applicable"])
        self.assertIsNone(shared_many_owners["options"]["sharded_by_owner"]["commands_per_s"])
        self.assertIsNone(shared_many_owners["options"]["sharded_by_owner"]["cmd_tx_per_s"])
        self.assertIsNone(shared_many_owners["options"]["sharded_by_owner"]["headroom_ratio"])
        self.assertIsNone(shared_many_owners["options"]["sharded_by_owner"]["data_kind"])
        self.assertEqual(shared_many_owners["verdict"], "server_db_candidate_needs_migration_plan")

        shared_many_owners_approved = qm.compare_storage_options(
            device_count=1000,
            owner_count=1000,
            shared_mutable_set=True,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
            reversible_migration_ready=True,
            human_l4_approved=True,
        )
        self.assertEqual(shared_many_owners_approved["verdict"], "server_db_justified_for_shared_set")

        # Non-shared single owner below headroom_target stays measure_first.
        non_shared_under_cap = qm.compare_storage_options(
            device_count=10,
            owner_count=1,
            shared_mutable_set=False,
            required_cmd_tx_per_s=500.0,
            measured_tx_fixed_ms=3.505,
            bottleneck_is_storage=True,
        )
        self.assertEqual(non_shared_under_cap["verdict"], "measure_first")

        # Zero required load short-circuits to local_sufficient before Q1/Q2.
        zero_load = qm.compare_storage_options(
            device_count=10,
            owner_count=1,
            shared_mutable_set=True,
            required_cmd_tx_per_s=0.0,
            measured_tx_fixed_ms=None,
            bottleneck_is_storage=None,
        )
        self.assertEqual(zero_load["verdict"], "local_sufficient")

    def test_determinism_and_soak_preset(self) -> None:
        run_a = qm.run_preset("soak_24h_profile_44_49")
        run_b = qm.run_preset("soak_24h_profile_44_49")
        self.assertEqual(json.dumps(run_a, sort_keys=True), json.dumps(run_b, sort_keys=True))
        self.assertEqual(run_a["duration_s"], 3600)
        self.assertEqual(run_a["commands"]["silent_loss"], 0)
        cmd = run_a["commands"]
        ana = run_a["analytics"]
        self.assertEqual(
            cmd["submitted_unique"],
            cmd["served"] + cmd["backlog_end"] + cmd["rejected_final"] + cmd["in_retry_wait_end"],
        )
        self.assertEqual(
            ana["submitted_unique"],
            ana["served"] + ana["backlog_end"] + ana["rejected_final"] + ana["dropped_optional"],
        )
        self.assertEqual(ana["dropped_optional"], 25_432)
        self.assertEqual(run_a["pause_recovery"]["ticks_overflow_after_pause"], 1)
        self.assertEqual(run_a["pause_recovery"]["drain_time_s"], 25)
        self.assertEqual(run_a["pause_recovery"]["recovery_status"], "drained_with_loss")

    def test_validation_rejects_nan_negative_crash_and_missing_pause(self) -> None:
        ev = [qm.CohortEventSpec(event_id=0, submit_ms=0.0)]
        with self.assertRaises(ValueError):
            qm.EventCohortConfig(name="neg_crash", service_time_ms=1.0, crash_at_ms=-1.0).validate(ev)
        with self.assertRaises(ValueError):
            qm.EventCohortConfig(name="nan_svc", service_time_ms=float("nan")).validate(ev)
        with self.assertRaises(ValueError):
            qm.EventCohortConfig(name="inf_cut", service_time_ms=1.0, cutoff_ms=float("inf")).validate(ev)
        with self.assertRaises(ValueError):
            qm.EventCohortConfig(
                name="neg_pause", service_time_ms=1.0, pause_windows_ms=((-1.0, 2.0),)
            ).validate(ev)
        with self.assertRaises(ValueError):
            qm.RateScenarioConfig(
                name="missing_pause_start",
                regime="pause_recovery",
                nodes=1,
                pause_start_s=None,
                pause_duration_s=10,
                recovery_tx_per_s=1200.0,
            ).validate()
        with self.assertRaises(ValueError):
            qm.RateScenarioConfig(
                name="zero_pause_duration",
                regime="pause_recovery",
                nodes=1,
                pause_start_s=0,
                pause_duration_s=0,
                recovery_tx_per_s=1200.0,
            ).validate()
        with self.assertRaises(ValueError):
            qm.RateScenarioConfig(
                name="nan_writer",
                regime="steady",
                nodes=1,
                writer_tx_per_s=float("nan"),
            ).validate()
        for bad_label, bad_val in (
            ("nan", float("nan")),
            ("inf", float("inf")),
            ("-inf", float("-inf")),
        ):
            for param in (
                "tx_per_command",
                "tx_fixed_ms",
                "tx_per_item_ms",
                "service_tx_per_s",
            ):
                with self.subTest(func="sqlite_writer_capacity", param=param, val=bad_label):
                    kwargs = {param: bad_val}
                    with self.assertRaises(ValueError):
                        qm.sqlite_writer_capacity(**kwargs)
            for param in (
                "required_cmd_tx_per_s",
                "headroom_target",
                "tx_per_command",
                "service_tx_per_s",
                "measured_tx_fixed_ms",
                "measured_tx_per_item_ms",
                "modeled_tx_fixed_ms",
                "modeled_tx_per_item_ms",
            ):
                with self.subTest(func="compare_storage_options", param=param, val=bad_label):
                    kwargs = {
                        "device_count": 50,
                        "owner_count": 1,
                        "shared_mutable_set": True,
                        "required_cmd_tx_per_s": 500.0,
                        "measured_tx_fixed_ms": 3.505,
                        "bottleneck_is_storage": True,
                        "reversible_migration_ready": True,
                        "human_l4_approved": True,
                        param: bad_val,
                    }
                    with self.assertRaises(ValueError):
                        qm.compare_storage_options(**kwargs)
            for param in ("events_per_node_per_s", "compression_ratio"):
                with self.subTest(func="compute_telemetry_arithmetic", param=param, val=bad_label):
                    kwargs = {
                        "nodes": 1,
                        "events_per_node_per_s": 1.0,
                        "payload_bytes": 100,
                        "duration_s": 1,
                        "compression_ratio": 1.0,
                        param: bad_val,
                    }
                    with self.assertRaises(ValueError):
                        qm.compute_telemetry_arithmetic(**kwargs)
            with self.subTest(func="generate_steady_events", val=bad_label):
                with self.assertRaises(ValueError):
                    qm.generate_steady_events(count=1, window_ms=bad_val)
            with self.subTest(func="generate_sync_burst_events", val=bad_label):
                with self.assertRaises(ValueError):
                    qm.generate_sync_burst_events(count=1, burst_at_ms=bad_val)
            with self.subTest(func="generate_periodic_burst_events", val=bad_label):
                with self.assertRaises(ValueError):
                    qm.generate_periodic_burst_events(bursts=1, per_burst=1, period_ms=bad_val)


if __name__ == "__main__":
    unittest.main()
