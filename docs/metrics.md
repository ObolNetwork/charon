# Prometheus Metrics

This document contains all the prometheus metrics exposed by a charon node.

All metrics contain the following labels, so they are omitted from the table below:
- `cluster_hash`: The cluster lock hash uniquely identifying the cluster.
- `cluster_name`: The cluster lock name.
- `cluster_network`: The cluster network name; goerli, mainnet, etc.
- `cluster_peer`: The name of this node in the cluster. It is determined from the operator ENR.

The `cluster_*` labels uniquely identify a specific node`s metrics which is required
when storing metrics from multiple nodes or clusters in one Prometheus instance.

| Name | Type | Help | Labels |
|---|---|---|---|
| `app_beacon_node_peers` | Gauge | Gauge set to the peer count of the upstream beacon node |  |
| `app_beacon_node_sse_block` | Histogram | Block imported into fork choice delay, supplied by beacon node`s SSE endpoint. Values below the attestation due offset (4s pre-gloas, 3s post-gloas for Ethereum mainnet) are considered safe | `addr` |
| `app_beacon_node_sse_block_gossip` | Histogram | Block reception via gossip delay, supplied by beacon node`s SSE endpoint. Values below the attestation due offset (4s pre-gloas, 3s post-gloas for Ethereum mainnet) are considered safe | `addr` |
| `app_beacon_node_sse_block_processing_time` | Histogram | Time in seconds between block gossip and head events, indicating block processing time. Lower values indicate better CPU/disk/RAM performance. | `addr` |
| `app_beacon_node_sse_chain_reorg_depth` | Histogram | Chain reorg depth, supplied by beacon node`s SSE endpoint | `addr` |
| `app_beacon_node_sse_dependent_root_mismatch_total` | Counter | Total number of head events whose duty dependent root differed from the cached attester duties, invalidating them | `addr` |
| `app_beacon_node_sse_head_delay` | Histogram | Delay in seconds between slot start and head update, supplied by beacon node`s SSE endpoint. Values up to the end of the slot (12s for Ethereum mainnet) are considered safe. | `addr` |
| `app_beacon_node_sse_head_slot` | Gauge | Current beacon node head slot, supplied by beacon node`s SSE endpoint | `addr` |
| `app_beacon_node_version` | Gauge | Constant gauge with labels set to the version, beacon_id and addr of the upstream beacon node | `version, beacon_id, addr` |
| `app_builder_config_boost_factor_percent` | Gauge | The configured percentage multiplier applied to builder bid values. Absent when no builder URLs are configured. |  |
| `app_builder_config_max_execution_payment_gwei` | Gauge | The configured maximum execution layer payment in gwei counted when valuing a builder bid. Absent when no builder URLs are configured. |  |
| `app_builder_config_min_bid_gwei` | Gauge | The configured minimum builder bid value in gwei. Absent when no builder URLs are configured. |  |
| `app_builder_config_url` | Gauge | Constant gauge set to 1 for each configured builder URL. Absent when no builder URLs are configured. | `url` |
| `app_cache_hits_total` | Counter | Total number of times the cache was used | `endpoint` |
| `app_cache_invalidated_reorg_total` | Counter | Total number of times the cache was invalidated due to a chain reorg | `endpoint` |
| `app_cache_misses_total` | Counter | Total number of times the cache was missed | `endpoint` |
| `app_eth2_errors_total` | Counter | Total number of errors returned by eth2 beacon node requests | `endpoint` |
| `app_eth2_latency_seconds` | Histogram | Latency in seconds for eth2 beacon node requests | `endpoint` |
| `app_eth2_requests_total` | Counter | Total number of requests sent to eth2 beacon node | `endpoint` |
| `app_eth2_using_fallback` | Gauge | Indicates if client is using fallback (1) or primary (0) beacon node |  |
| `app_execution_layer_version` | Gauge | Constant gauge with labels set to the version of the upstream execution layer | `version` |
| `app_feature_flags` | Gauge | Constant gauge with custom enabled feature flags | `feature_flags` |
| `app_fork_current_activation_epoch` | Gauge | Constant gauge with the epoch at which the current fork activated, labelled by the fork name, e.g. gloas | `fork` |
| `app_fork_next_activation_epoch` | Gauge | Constant gauge with the epoch at which the next scheduled fork activates, labelled by the fork name, e.g. heze. Absent if no fork is scheduled | `fork` |
| `app_fork_readiness` | Gauge | Constant gauge set to 1 per fork and component with the fork readiness status: ready, upgrade_required, known_issues or unknown. The address label is set for per-beacon-node rows and per-validator-client user agent rows, where unknown is used for validator clients not sending a user agent, e.g. Lighthouse | `fork, component, status, address` |
| `app_fork_schedule_conflict` | Gauge | Constant gauge set to 1 for a fork the beacon nodes schedule at different epochs, of which the earliest is applied, labelled by the fork name. Absent if they agree | `fork` |
| `app_git_commit` | Gauge | Constant gauge with label set to current git commit hash | `git_hash` |
| `app_health_checks` | Gauge | Application health checks by name and severity. Set to 1 for failing, 0 for ok. | `severity, name, description` |
| `app_health_checks_failed_total` | Counter | Total number of times each health check has been observed failing. Allows querying historical failures via increase(). | `severity, name, description` |
| `app_health_metrics_high_cardinality` | Gauge | Metrics with high cardinality by name. | `name` |
| `app_log_error_total` | Counter | Total count of logged errors by topic | `topic` |
| `app_log_loki_dropped_total` | Counter | Total count of dropped log lines due to full buffer |  |
| `app_log_warn_total` | Counter | Total count of logged warnings by topic | `topic` |
| `app_monitoring_readyz` | Gauge | Set to 1 if the node is operational and monitoring api `/readyz` endpoint is returning 200s. Else `/readyz` is returning 500s and this metric is either set to 2 if the beacon node is down, or3 if the beacon node is syncing, or4 if quorum peers are not connected. |  |
| `app_peer_name` | Gauge | Constant gauge with label set to the name of the cluster peer | `peer_name` |
| `app_peerinfo_builder_api_enabled` | Gauge | Set to 1 if builder API is enabled on this peer, else 0 if disabled. | `peer` |
| `app_peerinfo_clock_offset_seconds` | Gauge | Peer clock offset in seconds | `peer` |
| `app_peerinfo_dv_client` | Gauge | Constant gauge with dv_client label set to the peer`s distributed validator client type. | `peer, dv_client` |
| `app_peerinfo_git_commit` | Gauge | Constant gauge with git_hash label set to peer`s git commit hash. | `peer, git_hash` |
| `app_peerinfo_index` | Gauge | Constant gauge set to the peer index in the cluster definition | `peer` |
| `app_peerinfo_nickname` | Gauge | Constant gauge with nickname label set to peer`s charon nickname. | `peer, peer_nickname` |
| `app_peerinfo_proposer_config_mismatch` | Gauge | Set to 1 if the peer`s proposer config revision hash differs from this node`s, else 0. Absent for peers not reporting a proposer config hash. | `peer` |
| `app_peerinfo_start_time_secs` | Gauge | Constant gauge set to the peer start time of the binary in unix seconds | `peer` |
| `app_peerinfo_version` | Gauge | Constant gauge with version label set to peer`s charon version. | `peer, version` |
| `app_peerinfo_version_support` | Gauge | Set to 1 if the peer`s version is supported by (compatible with) the current version, else 0 if unsupported. | `peer` |
| `app_proposer_config_invalid` | Gauge | Set to 1 while the proposer config file fails validation or cannot be loaded, 0 otherwise. |  |
| `app_proposer_config_revision` | Gauge | The revision of the loaded proposer config document, 0 for an unsigned document derived locally from the lock and flags. |  |
| `app_start_time_secs` | Gauge | Gauge set to the app start time of the binary in unix seconds |  |
| `app_validator_stack_params` | Gauge | Parameters for each component of the validator stack in which this Charon instance is deployed into | `component, cli_parameters` |
| `app_version` | Gauge | Constant gauge with label set to current app version | `version` |
| `cluster_network` | Gauge | Constant gauge with label set to the current network (chain) | `network` |
| `cluster_operators` | Gauge | Number of operators in the cluster lock |  |
| `cluster_threshold` | Gauge | Aggregation threshold in the cluster lock |  |
| `cluster_validators` | Gauge | Number of validators in the cluster lock |  |
| `core_bcast_broadcast_delay_seconds` | Histogram | Duty broadcast delay since the expected duty submission in seconds by type | `duty` |
| `core_bcast_broadcast_total` | Counter | The total count of successfully broadcast duties by type | `duty` |
| `core_bcast_builder_preferences_rejected_total` | Counter | The total count of builder preferences entries rejected by builder URL | `builder` |
| `core_bcast_proposal_source_total` | Counter | The total count of successfully broadcast gloas block proposals by builder source (local, p2p, direct) and builder host when direct | `source, builder` |
| `core_consensus_decided_delay_seconds` | Histogram | Time from the duty start to the consensus decision. The round and first_leader (round 1 leader peer index) labels are only set for the proposer duty | `protocol, duty, timer, round, first_leader` |
| `core_consensus_decided_leader_index` | Gauge | Index of the decided leader by protocol and duty | `protocol, duty` |
| `core_consensus_decided_rounds` | Gauge | Number of decided rounds by protocol, duty, and timer | `protocol, duty, timer` |
| `core_consensus_decided_total` | Counter | Total count of decided consensus instances by protocol, duty, timer, decided round and round 1 leader peer index | `protocol, duty, timer, round, first_leader` |
| `core_consensus_duration_seconds` | Histogram | Duration of the consensus process by protocol, duty, and timer | `protocol, duty, timer` |
| `core_consensus_error_total` | Counter | Total count of consensus errors by protocol | `protocol` |
| `core_consensus_insufficient_round_changes_total` | Counter | Total count of consensus instances with insufficient round change messages by protocol, duty, timer, and outcome (decided or timeout) | `protocol, duty, timer, outcome` |
| `core_consensus_phase_duration_seconds` | Histogram | Duration of the phases (round_change, pre_prepare, prepare, commit) of the decided round, each from the previous phase, the first from the round start (the duty start in round 1). The round and first_leader labels are only set for the proposer duty | `protocol, duty, timer, round, first_leader, phase` |
| `core_consensus_restart_skipped_total` | Counter | Total count of consensus instances by duty in which this node did not vote, only observed, since they may have started before it (re)started | `duty` |
| `core_consensus_round_timeouts_total` | Counter | Total count of timed out consensus rounds by protocol, duty, timer, round, peer index of the round`s leader and how far the round got (none, pre_prepare, prepare) | `protocol, duty, timer, timed_out_round, leader, reached` |
| `core_consensus_timeout_total` | Counter | Total count of consensus timeouts by protocol, duty, and timer | `protocol, duty, timer` |
| `core_fetcher_proposal_blinded` | Gauge | Whether the fetched proposal was built by a builder via p2p (1, blinded pre-gloas), locally (2) or by a direct builder (3), labelled by builder host when direct | `builder` |
| `core_fetcher_proposal_local_mismatch_fee_recipient` | Gauge | Counts the number of times a local proposal has a mismatched fee recipient |  |
| `core_fetcher_proposal_value_gwei_total` | Counter | Sum of the values of fetched gloas proposals in gwei by type: the builder bid value (builder bids only), the execution payload value and the consensus block value (when known) | `type` |
| `core_fetcher_proposal_values_total` | Counter | Number of values of fetched gloas proposals added to core_fetcher_proposal_value_gwei_total by type | `type` |
| `core_parsigdb_exit_total` | Counter | Total number of partially signed voluntary exits per public key | `pubkey` |
| `core_parsigdb_store` | Histogram | Latency of partial signatures received since earliest expected time, per duty, per peer index | `duty, peer_idx` |
| `core_parsigex_set_verification_seconds` | Histogram | Duration to verify all partial signatures in a received set, in seconds | `duty` |
| `core_payloadex_blobs_per_proposal` | Histogram | Number of blobs of agreed self-built proposals shared by this node, each 128 KiB plus 6 KiB of KZG proofs on the wire |  |
| `core_payloadex_contents_delay_seconds` | Histogram | Delay from this node`s decision on an agreed self-built proposal until it holds the execution payload contents, by source (pushed by the proposer or requested from peers) | `source` |
| `core_payloadex_envelope_size_bytes` | Histogram | Size of the execution payload envelope of agreed self-built proposals shared by this node |  |
| `core_payloadex_received_total` | Counter | Total number of execution payload contents received from peers, pushed or requested, by result (accepted or rejected) | `result` |
| `core_payloadex_requested_total` | Counter | Total number of agreed self-built proposals whose execution payload contents this node had to request from its peers, the proposer`s push not having arrived in time |  |
| `core_payloadex_served_total` | Counter | Total number of execution payload contents requests from peers, by result (found or missing) | `result` |
| `core_payloadex_shared_total` | Counter | Total number of agreed self-built proposals whose execution payload contents this node shared with its peers |  |
| `core_pqdv_key_exhausted_total` | Counter | Total count of epochs, per key, in which a leanXMSS key had no leaf left for a duty; its duties are skipped |  |
| `core_pqdv_key_remaining_epochs` | Gauge | Epochs the cluster`s leanXMSS keys can still sign for, the least across keys; 0 once they have expired |  |
| `core_pqdv_participation_fence_write_seconds` | Histogram | Duration of the PQ participation fence`s durable write before this node`s first consensus message of a slot |  |
| `core_pqdv_restart_recovery_until_slot` | Gauge | First slot this node takes part in PQ duties after recovering a missing or unreadable participation fence, or 0 |  |
| `core_pqdv_rho_total` | Counter | Total count of decided PQ duties` validators by how rho formed: decided (from the decided COMMITs), waited (not from them), later (from a later COMMIT) | `outcome` |
| `core_pqdv_round1_share_rejected_total` | Counter | Total count of slots in which a peer`s PQ round-1 shares failed their commitment while rho formed without them | `peer` |
| `core_scheduler_current_epoch` | Gauge | The current epoch |  |
| `core_scheduler_current_slot` | Gauge | The current slot |  |
| `core_scheduler_duty_total` | Counter | The total count of duties scheduled by type | `duty` |
| `core_scheduler_leanxmss_ptc_skipped_total` | Counter | The count of leanXMSS keys without a PTC range, once per epoch: they skip their PTC seats (reason no_ptc_range) |  |
| `core_scheduler_skipped_slots_total` | Counter | Total number times slots were skipped |  |
| `core_scheduler_submit_registration_errors_total` | Counter | The total count of failed submit registration requests |  |
| `core_scheduler_submit_registration_total` | Counter | The total number of submit registration requests |  |
| `core_scheduler_validator_balance_gwei` | Gauge | Total balance of a validator by public key | `pubkey_full, pubkey` |
| `core_scheduler_validator_status` | Gauge | Gauge with validator pubkey and status as labels, value=1 is current status, value=0 is previous. | `pubkey_full, pubkey, status` |
| `core_scheduler_validators_active` | Gauge | Number of active validators |  |
| `core_sigagg_slot_aggregation_seconds` | Histogram | Total duration to aggregate all validators for a duty in a slot, in seconds | `duty` |
| `core_tracker_aggregate_duration_seconds` | Histogram | Time from a threshold of partial signatures to the aggregate being stored, of duties that reached consensus. The round and first_leader labels are only set for the proposer duty and its randao and execution payload envelope | `duty, round, first_leader` |
| `core_tracker_attestation_expect_total` | Counter | Total number of expected attestations for the slot (counts individual attestations, not duties) |  |
| `core_tracker_attestation_success_total` | Counter | Total number of successful attestations for the slot (counts individual attestations, not duties) |  |
| `core_tracker_builder_request_auths_total` | Counter | Total number of partially signed builder request auths by peer and builder host, those for builders not configured on this node counted as unknown | `peer, builder` |
| `core_tracker_early_partials_total` | Counter | Total number of partial signatures from peers stored before this node stored the consensus decision, by duty type | `duty` |
| `core_tracker_expect_duties_total` | Counter | Total number of expected duties (failed + success) by type | `duty` |
| `core_tracker_failed_duties_total` | Counter | Total number of failed duties by type | `duty` |
| `core_tracker_failed_duty_reasons_total` | Counter | Total number of failed duties by type and reason code | `duty, reason` |
| `core_tracker_inclusion_delay` | Gauge | Cluster`s average attestation inclusion delay in slots. Available only when attestation_inclusion feature flag is enabled. |  |
| `core_tracker_inclusion_missed_total` | Counter | Total number of broadcast duties never included in any block by type | `duty` |
| `core_tracker_inconsistent_parsigs_total` | Counter | Total number of duties that contained inconsistent partial signed data by duty type | `duty` |
| `core_tracker_parsig_cohort_rank_total` | Counter | Total sync committee partial signatures per peer per cohort rank (0=largest cohort), for detecting head disagreement | `duty, peer_idx, rank` |
| `core_tracker_participation` | Gauge | Set to 1 if peer participated successfully for the given duty or else 0 | `duty, peer` |
| `core_tracker_participation_expected_total` | Counter | Total number of expected participations (fail + success) by peer and duty type | `duty, peer` |
| `core_tracker_participation_missed_total` | Counter | Total number of missed participations by peer and duty type | `duty, peer` |
| `core_tracker_participation_success_total` | Counter | Total number of successful participations by peer and duty type | `duty, peer` |
| `core_tracker_participation_total` | Counter | Total number of successful participations by peer and duty type | `duty, peer` |
| `core_tracker_stage_duration_seconds` | Histogram | Duration of the stages (value_ready, fetch, vc_sign, partials_threshold, partials_all, publish) of duties that reached consensus. The round (decided round) and first_leader (round 1 leader peer index) labels are only set for the proposer duty and its randao and execution payload envelope. The envelope`s stages run from the proposer duty`s decision. partials_all is until every peer delivered a partial signature for the duty, not for each of its validators | `duty, stage, round, first_leader` |
| `core_tracker_success_duties_total` | Counter | Total number of successful duties by type | `duty` |
| `core_tracker_unexpected_events_total` | Counter | Total number of unexpected events by peer | `peer` |
| `core_validatorapi_builder_preferences_mismatch_total` | Counter | Total number of builder preferences submitted by the VC that mismatch this node`s builders, by builder host and reason: a configured builder without a request auth (missing) or an auth for a builder not configured (unknown) | `builder, reason` |
| `core_validatorapi_proposal_form` | Gauge | The form the validator client requested the latest gloas proposal in: none requested yet (0), stateless with its execution payload, which waits for the shared payload contents (1), or stateful (2) |  |
| `core_validatorapi_proposer_preferences_mismatch_total` | Counter | Total number of proposer preferences submitted by the VC that mismatch the cluster-lock value, by field | `field` |
| `core_validatorapi_proxy_request_latency_seconds` | Histogram | The validatorapi proxy request latencies in seconds by path | `path` |
| `core_validatorapi_request_error_total` | Counter | The total number of validatorapi request errors | `endpoint, status_code` |
| `core_validatorapi_request_latency_seconds` | Histogram | The validatorapi request latencies in seconds by endpoint | `endpoint` |
| `core_validatorapi_request_total` | Counter | The total number of requests per content-type and endpoint | `endpoint, content_type` |
| `core_validatorapi_vc_user_agent` | Gauge | Gauge with label set to user agent string of requests made by VC | `user_agent` |
| `p2p_concurrent_requests` | Histogram | Number of concurrently handled inbound messages, observed at each message arrival, by protocol and sending peer. Unlike the sampled inflight_requests gauge, this captures bursts between scrapes. | `protocol, peer` |
| `p2p_handler_duration_seconds` | Histogram | Duration of inbound libp2p message handling from stream accept to handler completion by protocol. Explains inflight_requests: inflight equals message rate times this duration. | `protocol` |
| `p2p_inflight_requests` | Gauge | Current number of inbound libp2p messages being handled (stream accept to handler completion) by protocol and sending peer. | `protocol, peer` |
| `p2p_message_handler_panics_total` | Counter | Total number of panics recovered while handling an inbound libp2p message by protocol and sending peer. A non-zero value indicates a handler bug or malformed peer message. | `protocol, peer` |
| `p2p_message_read_errors_total` | Counter | Total number of failures reading a libp2p message by protocol and sending peer. Includes messages exceeding the protocol read limit. | `protocol, peer` |
| `p2p_peer_connection_total` | Counter | Total number of libp2p connections per peer. | `peer` |
| `p2p_peer_connection_types` | Gauge | Current number of libp2p connections by peer, type (`direct` or `relay`), and protocol (`tcp`, `quic`). Note that peers may have multiple connections. | `peer, type, protocol` |
| `p2p_peer_network_receive_bytes_total` | Counter | Total number of network bytes received from the peer by protocol and transport. Transport is based on first active connection (accurate in steady state). | `peer, protocol, transport` |
| `p2p_peer_network_sent_bytes_total` | Counter | Total number of network bytes sent to the peer by protocol and transport. Transport is based on first active connection (accurate in steady state). | `peer, protocol, transport` |
| `p2p_peer_streams` | Gauge | Current number of libp2p streams by peer, direction (`inbound` or `outbound` or `unknown`), protocol and transport. | `peer, direction, protocol, transport` |
| `p2p_ping_error_total` | Counter | Total number of ping errors per peer | `peer` |
| `p2p_ping_latency_secs` | Histogram | Ping latencies in seconds per peer | `peer` |
| `p2p_ping_success` | Gauge | Whether the last ping was successful (1) or not (0). Can be used as proxy for connected peers | `peer` |
| `p2p_reachability_status` | Gauge | Current libp2p reachability status of this node as detected by autonat: unknown(0), public(1) or private(2). |  |
| `p2p_received_message_size_bytes` | Histogram | Size in bytes of received libp2p protobuf messages by protocol and sending peer. | `protocol, peer` |
| `p2p_relay_connection_types` | Gauge | Current number of libp2p connections by relay, type (`direct` or `relay`), and protocol (`tcp`, `quic`). Note that peers may have multiple connections. | `peer, type, protocol` |
| `p2p_relay_connections` | Gauge | Connected relays by name | `peer` |
| `p2p_send_duration_seconds` | Histogram | Wall-clock duration of synchronous libp2p Send (one-way) and SendReceive (round-trip) attempts, by peer, protocol, and topic. Sends with retries enabled observe each attempt separately, excluding backoff. Topic is a sub-protocol label (e.g. qbft_pre_prepare, parsigex_proposer); empty when not set by the caller. | `peer, protocol, topic` |
| `p2p_sent_message_size_bytes` | Histogram | Size in bytes of sent libp2p protobuf messages by protocol. Not labelled by peer since duty messages are broadcast identically to all peers. | `protocol` |
| `pq_dkg_batches` | Gauge | All MPC batches of the current PQ key ceremony, 0 until its seed generation ends. |  |
| `pq_dkg_batches_done` | Gauge | Finished MPC batches of the current PQ key ceremony. |  |
| `pq_dkg_ceremony_duration_seconds` | Histogram | Duration of a successful PQ key ceremony of one validator. |  |
| `pq_dkg_failures_total` | Counter | PQ DKG failures by reason: config, connect, peer_gone, ceremony, export, lock_mismatch, erasure. | `reason` |
| `pq_dkg_non_hybrid_streams_total` | Counter | PQ DKG and PQ test streams refused because their connection is not hybrid post-quantum, per peer. | `peer` |
| `pq_dkg_received_bytes_total` | Counter | Bytes of PQ DKG frames received from each peer, headers included. | `peer` |
| `pq_dkg_rounds` | Gauge | Most communication rounds of a finished batch of the current PQ key ceremony. |  |
| `pq_dkg_sent_bytes_total` | Counter | Bytes of PQ DKG frames sent to each peer, headers included. | `peer` |
| `pq_dkg_validators` | Gauge | Validators of the PQ key ceremonies. |  |
| `pq_dkg_validators_done` | Gauge | Validators whose PQ key ceremony finished. |  |
| `pq_test_direct` | Gauge | Set to 1 if charon alpha test dkg reached the peer over a direct connection, 0 if only via a relay. | `peer` |
| `pq_test_download_bytes_per_second` | Gauge | Throughput from each peer measured by charon alpha test dkg, with all links busy. | `peer` |
| `pq_test_estimated_ceremony_seconds` | Gauge | PQ key ceremony time estimated by charon alpha test dkg. |  |
| `pq_test_go` | Gauge | Set to 1 if charon alpha test dkg found the links fit for the planned PQ key ceremony, else 0. |  |
| `pq_test_rtt_seconds` | Gauge | Round-trip time to each peer measured by charon alpha test dkg, by stat: min, median, p90. | `peer, stat` |
| `pq_test_upload_bytes_per_second` | Gauge | Throughput to each peer measured by charon alpha test dkg, with all links busy. | `peer` |
| `relay_p2p_active_connections` | Gauge | Current number of active connections by peer and cluster | `peer, peer_cluster` |
| `relay_p2p_connection_total` | Counter | Total number of new connections by peer and cluster | `peer, peer_cluster` |
| `relay_p2p_network_receive_bytes_total` | Counter | Total number of network bytes received from the peer and cluster | `peer, peer_cluster` |
| `relay_p2p_network_sent_bytes_total` | Counter | Total number of network bytes sent to the peer and cluster | `peer, peer_cluster` |
| `relay_p2p_ping_latency` | Histogram | Ping latency by peer and cluster | `peer, peer_cluster` |
