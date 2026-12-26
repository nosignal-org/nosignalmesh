use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use chrono::Utc;
use openmapzim_iroh::policy::{
    LedbatState, MeshRuntimeState, PolicyConfig, PolicyEngine, RateLimitsUpdate,
    LEDBAT_BASE_BUCKET_SECS, LEDBAT_BASE_HISTORY_MINUTES, LEDBAT_UNCAPPED_FLOOR_KIB_S,
};

#[test]
fn steady_transoceanic_150ms_link_never_triggers_backoff() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_000_i64;
    let rtts = [150.0, 148.0, 151.0, 149.5, 152.0, 148.5, 150.0, 153.0, 150.0];

    for (i, &rtt) in rtts.iter().enumerate() {
        state.record_rtt_at(rtt, 100.0, 0.7, true, t0 + (i as i64) * 5);
        assert!(
            !state.backoff_active,
            "steady transoceanic sample {rtt} ms falsely triggered backoff (base={}, delta={})",
            state.base_rtt_ms,
            state.queuing_delay_ms
        );
        assert!(
            (state.aimd_scale - 1.0).abs() < 1e-9,
            "expected aimd_scale == 1.0, got {}",
            state.aimd_scale
        );
    }

    assert!((state.base_rtt_ms - 148.0).abs() < 1e-9);
    assert!((state.queuing_delay_ms - 2.0).abs() < 1e-9);
    assert_eq!(state.apply_scale(2000), 2000);
    assert_eq!(state.apply_scale_with_observed(0, 1500.0), 0);
}

#[test]
fn home_fiber_bufferbloat_spike_backs_off_and_recovers_smoothly() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_000_i64;

    // Warm up baseline on 15 ms home fiber.
    for i in 0..5 {
        state.record_rtt_at(15.0 + (i as f64) * 0.5, 100.0, 0.7, true, t0 + i * 2);
    }
    assert!((state.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!(!state.backoff_active);
    assert!((state.aimd_scale - 1.0).abs() < 1e-9);

    // Sustained bufferbloat spike to 130 ms (delta = 115 ms > 100 ms target).
    // Even across 80 consecutive congested samples over 2 minutes, base_rtt_ms must stay anchored
    // at 15 ms (RFC 6817 10-minute rolling minimum prevents baseline poisoning).
    state.record_rtt_at(130.0, 100.0, 0.7, true, t0 + 20);
    assert!(state.backoff_active);
    assert!((state.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!((state.queuing_delay_ms - 115.0).abs() < 1e-9);
    assert!((state.aimd_scale - 0.7).abs() < 1e-9);

    state.record_rtt_at(135.0, 100.0, 0.7, true, t0 + 22);
    assert!((state.aimd_scale - 0.49).abs() < 1e-9);

    for i in 0..80 {
        state.record_rtt_at(130.0, 100.0, 0.7, true, t0 + 25 + i * 2);
    }
    assert!(state.backoff_active);
    assert!(
        (state.base_rtt_ms - 15.0).abs() < 1e-9,
        "sustained congestion poisoned base_rtt_ms to {}",
        state.base_rtt_ms
    );
    assert!((state.aimd_scale - 0.1).abs() < 1e-9, "should floor at 0.1");

    // Queue drains: RTT returns to 15-20 ms; AIMD recovers additively (+0.05/sample) back to 1.0.
    let mut prev_scale = state.aimd_scale;
    let mut step = 0;
    while state.backoff_active && step < 40 {
        let recovery_rtt = 15.0 + ((step % 6) as f64);
        state.record_rtt_at(recovery_rtt, 100.0, 0.7, true, t0 + 200 + step * 2);
        assert!(
            state.aimd_scale >= prev_scale,
            "aimd_scale regressed during recovery: {} -> {}",
            prev_scale,
            state.aimd_scale
        );
        prev_scale = state.aimd_scale;
        step += 1;
    }

    assert!(!state.backoff_active, "failed to recover within {step} steps");
    assert!((state.aimd_scale - 1.0).abs() < 1e-9);
    assert!(
        step == 18,
        "expected 18 additive steps from 0.10 to >=0.99 (+0.05/step), took {step}"
    );
}

#[test]
fn route_shift_ages_stale_baseline_after_rolling_history_window() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_040_i64; // aligned inside a minute bucket

    // Establish 15 ms baseline at minute 0.
    state.record_rtt_at(15.0, 100.0, 0.7, true, t0);
    assert!((state.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!((state.queuing_delay_ms - 0.0).abs() < 1e-9);

    // Permanent route shift to 60 ms: delta is 45 ms (< 100 ms target), so no false backoff,
    // and baseline stays at 15 ms through minutes 1..9 before expiring at minute 10.
    for min in 1..LEDBAT_BASE_HISTORY_MINUTES {
        let ts = t0 + (min as i64) * LEDBAT_BASE_BUCKET_SECS;
        state.record_rtt_at(60.0, 100.0, 0.7, true, ts);
        assert!(!state.backoff_active);
        assert!(
            (state.base_rtt_ms - 15.0).abs() < 1e-9,
            "minute {min}: baseline expired prematurely ({})",
            state.base_rtt_ms
        );
        assert!((state.queuing_delay_ms - 45.0).abs() < 1e-9);
    }

    // At minute 10 (rolling 10-minute window has moved past minute 0), baseline adapts to 60 ms.
    let ts_aged = t0 + (LEDBAT_BASE_HISTORY_MINUTES as i64) * LEDBAT_BASE_BUCKET_SECS;
    state.record_rtt_at(60.0, 100.0, 0.7, true, ts_aged);
    assert!(
        (state.base_rtt_ms - 60.0).abs() < 1e-9,
        "expected base_rtt_ms to adapt to 60.0 ms, got {}",
        state.base_rtt_ms
    );
    assert!((state.queuing_delay_ms - 0.0).abs() < 1e-9);
    assert!(!state.backoff_active);
    assert!((state.aimd_scale - 1.0).abs() < 1e-9);
}

#[test]
fn large_route_shift_above_target_recovers_after_baseline_expiry() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_000_i64;

    // Start on 15 ms fiber, then permanently switch to a 150 ms link.
    state.record_rtt_at(15.0, 100.0, 0.7, true, t0);
    for min in 1..LEDBAT_BASE_HISTORY_MINUTES {
        state.record_rtt_at(150.0, 100.0, 0.7, true, t0 + (min as i64) * LEDBAT_BASE_BUCKET_SECS);
    }
    assert!(state.backoff_active);
    assert!((state.base_rtt_ms - 15.0).abs() < 1e-9);

    // Once minute 0 expires at minute 10, base_rtt_ms adapts to 150 ms and backoff clears smoothly.
    let mut ts = t0 + (LEDBAT_BASE_HISTORY_MINUTES as i64) * LEDBAT_BASE_BUCKET_SECS;
    state.record_rtt_at(150.0, 100.0, 0.7, true, ts);
    assert!((state.base_rtt_ms - 150.0).abs() < 1e-9);
    assert!((state.queuing_delay_ms - 0.0).abs() < 1e-9);

    for _ in 0..25 {
        ts += 5;
        state.record_rtt_at(150.0, 100.0, 0.7, true, ts);
    }
    assert!(!state.backoff_active);
    assert!((state.aimd_scale - 1.0).abs() < 1e-9);
}

#[test]
fn capped_and_uncapped_apply_scale_behave_deterministically() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_000_i64;

    // Healthy steady link: capped returns configured cap, uncapped returns 0 (unlimited).
    state.record_rtt_at(20.0, 100.0, 0.7, true, t0);
    assert!(!state.backoff_active);
    assert_eq!(state.apply_scale(1000), 1000);
    assert_eq!(state.apply_scale(0), 0);
    assert_eq!(state.apply_scale_with_observed(1000, 5000.0), 1000);
    assert_eq!(state.apply_scale_with_observed(0, 5000.0), 0);

    // Trigger backoff: delta = 140 ms > 100 ms -> aimd_scale = 0.7.
    state.record_rtt_at(160.0, 100.0, 0.7, true, t0 + 5);
    assert!(state.backoff_active);
    assert!((state.aimd_scale - 0.7).abs() < 1e-9);

    // Capped node scales configured cap directly (ignoring observed).
    assert_eq!(state.apply_scale(1000), 700);
    assert_eq!(state.apply_scale_with_observed(1000, 5000.0), 700);

    // Backward-compatible apply_scale(0) still returns 0.
    assert_eq!(state.apply_scale(0), 0);

    // Uncapped node with observed upload throughput derives temporary dynamic pacing ceiling.
    assert_eq!(state.apply_scale_with_observed(0, 1000.0), 700);
    assert_eq!(state.apply_scale_with_observed(0, 0.0), 0);
    assert_eq!(state.apply_scale_with_observed(0, -50.0), 0);
    assert_eq!(state.apply_scale_with_observed(0, f64::NAN), 0);

    // Floor protection prevents total upload starvation on very slow links.
    assert_eq!(
        state.apply_scale_with_observed(0, 10.0),
        LEDBAT_UNCAPPED_FLOOR_KIB_S
    );

    // Deeper backoff (0.49) narrows both capped and uncapped ceilings proportionally.
    state.record_rtt_at(170.0, 100.0, 0.7, true, t0 + 10);
    assert!((state.aimd_scale - 0.49).abs() < 1e-9);
    assert_eq!(state.apply_scale(1000), 490);
    assert_eq!(state.apply_scale_with_observed(0, 1000.0), 490);

    // Recovery cleanly releases uncapped ceiling back to 0 (unlimited) and capped back to 1000.
    for i in 0..15 {
        state.record_rtt_at(20.0, 100.0, 0.7, true, t0 + 15 + i * 2);
    }
    assert!(!state.backoff_active);
    assert!((state.aimd_scale - 1.0).abs() < 1e-9);
    assert_eq!(state.apply_scale(1000), 1000);
    assert_eq!(state.apply_scale_with_observed(0, 1000.0), 0);

    // When LEDBAT is disabled, both capped and uncapped bypass scaling immediately.
    state.record_rtt_at(250.0, 100.0, 0.7, false, t0 + 60);
    assert!(!state.backoff_active);
    assert_eq!(state.apply_scale(1000), 1000);
    assert_eq!(state.apply_scale_with_observed(0, 1000.0), 0);
}

#[test]
fn policy_engine_uncapped_dynamic_ceiling_engages_paces_and_releases() {
    let engine = PolicyEngine::in_memory(PolicyConfig::default());
    let wan_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    // Default config is uncapped (0 KiB/s) with LEDBAT enabled.
    assert_eq!(engine.config().rate_limits.global_upload_kib_s, 0);
    assert!(engine.config().rate_limits.ledbat_enabled);

    // Record 1 MiB (1024 KiB) WAN upload at steady 15 ms RTT.
    let exempt = engine
        .check_and_record_transfer("peer-wan", Some(wan_ip), "iroh_direct", true, 1024 * 1024, Some(15.0))
        .unwrap();
    assert!(!exempt);
    let (up_steady, down_steady, _) = engine.effective_rates_kib_s(Utc::now());
    assert_eq!(up_steady, 0, "steady uncapped node must remain unlimited");
    assert_eq!(down_steady, 0);
    assert!(engine.observed_wan_upload_kib_s() >= 1000.0);

    // Bufferbloat spike (130 ms -> delta 115 ms > 100 ms) engages dynamic upload ceiling.
    engine
        .check_and_record_transfer("peer-wan", Some(wan_ip), "iroh_direct", true, 16 * 1024, Some(130.0))
        .unwrap();
    let rt_spike = engine.runtime_state();
    assert!(rt_spike.ledbat.backoff_active);
    assert!((rt_spike.ledbat.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!((rt_spike.ledbat.queuing_delay_ms - 115.0).abs() < 1e-9);

    let (up_backed_off, down_backed_off, _) = engine.effective_rates_kib_s(Utc::now());
    assert!(
        up_backed_off > 0 && up_backed_off < 1040,
        "expected dynamic upload cap below observed ~1040 KiB/s, got {up_backed_off}"
    );
    assert_eq!(down_backed_off, 0);

    // Token bucket actively paces a large upload burst under the dynamic ceiling.
    let delay = engine
        .acquire_pace_delay(
            "peer-wan",
            Some(wan_ip),
            "iroh_direct",
            true,
            2 * 1024 * 1024,
            Utc::now(),
        )
        .unwrap();
    assert!(
        delay > Duration::ZERO,
        "expected non-zero pacing delay under uncapped LEDBAT backoff"
    );

    // Recovery raises the dynamic ceiling monotonically (no downward feedback spiral)
    // and releases cleanly back to 0 (unlimited) once backoff clears.
    let mut prev_up = up_backed_off;
    for _ in 0..8 {
        engine
            .check_and_record_transfer("peer-wan", Some(wan_ip), "iroh_direct", true, 16 * 1024, Some(18.0))
            .unwrap();
        let (cur_up, _, _) = engine.effective_rates_kib_s(Utc::now());
        if engine.runtime_state().ledbat.backoff_active {
            assert!(
                cur_up >= prev_up,
                "dynamic ceiling regressed during recovery: {prev_up} -> {cur_up}"
            );
            prev_up = cur_up;
        }
    }

    assert!(!engine.runtime_state().ledbat.backoff_active);
    let (up_released, _, _) = engine.effective_rates_kib_s(Utc::now());
    assert_eq!(up_released, 0, "uncapped node must release back to unlimited (0)");

    // Toggling ledbat_enabled=false while backed off immediately releases the dynamic ceiling.
    engine
        .check_and_record_transfer("peer-wan", Some(wan_ip), "iroh_direct", true, 16 * 1024, Some(150.0))
        .unwrap();
    assert!(engine.runtime_state().ledbat.backoff_active);
    assert!(engine.effective_rates_kib_s(Utc::now()).0 > 0);

    engine
        .update_rate_limits(RateLimitsUpdate {
            global_upload_kib_s: None,
            global_download_kib_s: None,
            per_peer_upload_kib_s: None,
            per_peer_download_kib_s: None,
            ledbat_enabled: Some(false),
            target_rtt_ms: None,
            backoff_factor: None,
        })
        .unwrap();
    assert!(!engine.runtime_state().ledbat.backoff_active);
    assert_eq!(engine.effective_rates_kib_s(Utc::now()).0, 0);
}

#[test]
fn legacy_ledbat_json_deserializes_cleanly_and_migrates_baseline() {
    // Old persisted LedbatState JSON missing base_rtt_ms, queuing_delay_ms, and base_rtt_buckets.
    let legacy_ledbat_json = r#"{
        "enabled": true,
        "target_rtt_ms": 100.0,
        "backoff_factor": 0.7,
        "observed_rtt_p50_ms": 18.0,
        "observed_rtt_p95_ms": 22.0,
        "backoff_active": false,
        "aimd_scale": 1.0,
        "samples": [15.0, 18.0, 22.0]
    }"#;

    let mut ledbat: LedbatState =
        serde_json::from_str(legacy_ledbat_json).expect("legacy LedbatState JSON must deserialize");
    assert!((ledbat.base_rtt_ms - 0.0).abs() < 1e-9);
    assert!((ledbat.queuing_delay_ms - 0.0).abs() < 1e-9);
    assert!(ledbat.base_rtt_buckets.is_empty());

    // First post-upgrade spike inherits the 15.0 ms baseline from legacy `samples`.
    ledbat.record_rtt_at(130.0, 100.0, 0.7, true, 1_700_000_000);
    assert!((ledbat.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!((ledbat.queuing_delay_ms - 115.0).abs() < 1e-9);
    assert!(ledbat.backoff_active);

    // Full legacy MeshRuntimeState JSON also deserializes without error.
    let legacy_runtime_json = format!(
        r#"{{
            "wan_upload_bytes": 1024,
            "wan_download_bytes": 2048,
            "lan_upload_bytes": 0,
            "lan_download_bytes": 0,
            "wan_exempt_lan_bytes": 0,
            "ledbat": {legacy_ledbat_json}
        }}"#
    );
    let rt: MeshRuntimeState = serde_json::from_str(&legacy_runtime_json)
        .expect("legacy MeshRuntimeState JSON must deserialize");
    assert_eq!(rt.wan_upload_bytes, 1024);
    assert_eq!(rt.ledbat.samples.len(), 3);

    // Round-trip serialization preserves new baseline/bucket state.
    let encoded = serde_json::to_string(&ledbat).unwrap();
    let decoded: LedbatState = serde_json::from_str(&encoded).unwrap();
    assert!((decoded.base_rtt_ms - 15.0).abs() < 1e-9);
    assert!((decoded.queuing_delay_ms - 115.0).abs() < 1e-9);
    assert_eq!(decoded.base_rtt_buckets.len(), 1);
}

#[test]
fn invalid_rtt_and_backward_clock_steps_are_handled_safely() {
    let mut state = LedbatState::default();
    let t0 = 1_700_000_000_i64;

    state.record_rtt_at(25.0, 100.0, 0.7, true, t0);
    state.record_rtt_at(f64::NAN, 100.0, 0.7, true, t0 + 1);
    state.record_rtt_at(f64::INFINITY, 100.0, 0.7, true, t0 + 2);
    state.record_rtt_at(-10.0, 100.0, 0.7, true, t0 + 3);
    assert!((state.base_rtt_ms - 25.0).abs() < 1e-9);
    assert!(!state.backoff_active);

    // Simulate NTP clock stepping backwards by 30 minutes: future buckets are dropped cleanly.
    state.record_rtt_at(40.0, 100.0, 0.7, true, t0 - 1800);
    assert!((state.base_rtt_ms - 40.0).abs() < 1e-9);
    assert!((state.queuing_delay_ms - 0.0).abs() < 1e-9);
    assert!(!state.backoff_active);
}
