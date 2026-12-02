//! Authenticate one Turnkey activity delivery, acknowledge it, and queue it for a vote.

mod activity;
#[cfg(test)]
mod test_support;
mod verification;
mod worker;

use crate::{response::AppError, state::AppState};
use activity::ActivityWebhookPayload;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
pub(crate) use verification::WebhookVerifier;
use worker::Enqueued;
pub(crate) use worker::{VoteQueue, WorkerConfig};

const ACTIVITY_UPDATES: &str = "ACTIVITY_UPDATES";

/// Handle one signed Turnkey activity update.
///
/// Turnkey allows about 1.5 seconds per delivery attempt and retries once, so this handler
/// does only the cheap work: authenticate, parse, deduplicate, and enqueue. Evaluation and
/// the vote happen in the worker after the `204` has been returned.
pub(crate) async fn turnkey_activity_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<StatusCode, AppError> {
    let delivery = state
        .webhook_verifier
        .verify(&headers, &raw_body)
        .await
        .map_err(|error| {
            if error.is_retryable() {
                AppError::service_unavailable(error.to_string())
            } else {
                AppError::unauthorized(error.to_string())
            }
        })?;
    if delivery.event_type != ACTIVITY_UPDATES {
        return Err(AppError::bad_request(
            "unexpected Turnkey webhook event type",
        ));
    }

    // JSON is deliberately parsed only after signature verification over the exact bytes.
    let activity: ActivityWebhookPayload = serde_json::from_slice(&raw_body)
        .map_err(|error| AppError::bad_request(format!("invalid activity payload: {error}")))?;
    if delivery.organization_id != state.turnkey_organization_id
        || activity.organization_id != state.turnkey_organization_id
    {
        return Err(AppError::unauthorized(
            "webhook organization does not match this deployment",
        ));
    }

    let activity_id = activity.id.clone();
    match state.vote_queue.enqueue(&delivery.event_id, activity) {
        Ok(Enqueued::Accepted) => {
            tracing::info!(%activity_id, event_id = %delivery.event_id, "queued Turnkey activity");
        }
        Ok(Enqueued::Duplicate) => {
            tracing::info!(%activity_id, event_id = %delivery.event_id, "duplicate Turnkey delivery");
        }
        // The only retryable outcome after authentication: nothing was recorded for this event.
        Err(worker::QueueFull) => {
            return Err(AppError::service_unavailable("vote queue is full"));
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::test_support::*;
    use super::verification::ORGANIZATION_ID_HEADER;
    use super::worker::Outcome;
    use super::*;
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt as _;
    use qos_p256::P256Pair;
    use std::time::Duration;
    use tower::ServiceExt as _;

    /// Retry quickly so tests do not wait on production backoff.
    fn fast_retries() -> WorkerConfig {
        WorkerConfig {
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            ..WorkerConfig::default()
        }
    }

    fn state_for_test(base_url: String, worker_config: WorkerConfig) -> AppState {
        AppState::with_worker_config(
            P256Pair::generate().expect("quorum key should generate"),
            "organization-id".to_owned(),
            base_url,
            worker_config,
        )
        .expect("state should build")
    }

    #[tokio::test]
    async fn endpoint_votes_with_quorum_key_once_per_event() {
        let webhook_signing_key = SigningKey::from_bytes(&[4; 32]);
        let (base_url, captured_votes) = spawn_turnkey_server(webhook_signing_key.clone()).await;
        let quorum_key = P256Pair::generate().expect("quorum key should generate");
        let expected_public_key = qos_hex::encode(
            quorum_key
                .public_key()
                .signing_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        let state = AppState::new(quorum_key, "organization-id".to_owned(), base_url)
            .expect("app state should build");
        let app = crate::router::router_with_state(state.clone());
        let public_key_response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/turnkey/api_public_key")
                    .body(axum::body::Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should execute");
        assert_eq!(public_key_response.status(), StatusCode::OK);
        let public_key_body = public_key_response
            .into_body()
            .collect()
            .await
            .expect("response should collect")
            .to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&public_key_body)
                .expect("public key is JSON"),
            serde_json::json!({"publicKey": expected_public_key, "curveType": "API_KEY_CURVE_P256"})
        );
        let body = webhook_body(Some(&valid_aptos_transaction()));

        let response = app
            .clone()
            .oneshot(webhook_request(
                &webhook_signing_key,
                "event-1",
                body.clone(),
            ))
            .await
            .expect("webhook request should execute");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        wait_for("the approval vote", || {
            state.vote_queue.outcome_count(Outcome::Approved) == 1
        })
        .await;

        // A redelivery of the same event is acknowledged without a second vote.
        let duplicate = app
            .clone()
            .oneshot(webhook_request(
                &webhook_signing_key,
                "event-1",
                body.clone(),
            ))
            .await
            .expect("duplicate request should execute");
        assert_eq!(duplicate.status(), StatusCode::NO_CONTENT);
        assert_eq!(state.vote_queue.outcome_count(Outcome::Duplicate), 1);

        // A different event for the same activity is a new delivery and votes again.
        let second_event = app
            .oneshot(webhook_request(&webhook_signing_key, "event-2", body))
            .await
            .expect("second event should execute");
        assert_eq!(second_event.status(), StatusCode::NO_CONTENT);
        wait_for("the second event's vote", || {
            state.vote_queue.outcome_count(Outcome::Approved) == 2
        })
        .await;

        let votes = captured_votes.lock().expect("captured votes lock poisoned");
        assert_eq!(votes.len(), 2);
        for vote in votes.iter() {
            assert_eq!(vote.path, "approve");
            verify_vote(vote, "ACTIVITY_TYPE_APPROVE_ACTIVITY", &expected_public_key);
        }
    }

    #[tokio::test]
    async fn endpoint_rejects_aptos_missing_payload_and_enforces_body_limit() {
        let webhook_signing_key = SigningKey::from_bytes(&[5; 32]);
        let (base_url, captured_votes) = spawn_turnkey_server(webhook_signing_key.clone()).await;
        let quorum_key = P256Pair::generate().expect("quorum key should generate");
        let expected_public_key = qos_hex::encode(
            quorum_key
                .public_key()
                .signing_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        let state = AppState::new(quorum_key, "organization-id".to_owned(), base_url)
            .expect("app state should build");
        let app = crate::router::router_with_state(state.clone());
        let response = app
            .clone()
            .oneshot(webhook_request(
                &webhook_signing_key,
                "event-2",
                webhook_body(None),
            ))
            .await
            .expect("webhook request should execute");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let ignored_types = [
            "ACTIVITY_TYPE_SIGN_TRANSACTION_V2",
            "ACTIVITY_TYPE_SIGN_TRANSACTION",
            "ACTIVITY_TYPE_SIGN_RAW_PAYLOAD",
            "ACTIVITY_TYPE_SIGN_RAW_PAYLOADS",
            "ACTIVITY_TYPE_EXPORT_WALLET",
            "ACTIVITY_TYPE_UPDATE_ROOT_QUORUM",
        ];
        for activity_type in ignored_types {
            let mut ignored = activity_fixture();
            ignored["type"] = serde_json::json!(activity_type);
            let response = app
                .clone()
                .oneshot(webhook_request(
                    &webhook_signing_key,
                    activity_type,
                    serde_json::to_vec(&ignored).expect("activity serializes"),
                ))
                .await
                .expect("request should execute");
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        let mut wrong_organization = webhook_request(
            &webhook_signing_key,
            "event-wrong-organization",
            webhook_body(Some(&valid_aptos_transaction())),
        );
        wrong_organization.headers_mut().insert(
            ORGANIZATION_ID_HEADER,
            "different-organization"
                .parse()
                .expect("organization header should parse"),
        );
        let response = app
            .clone()
            .oneshot(wrong_organization)
            .await
            .expect("wrong-organization request should execute");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut tampered = webhook_request(
            &webhook_signing_key,
            "event-tampered",
            webhook_body(Some(&valid_aptos_transaction())),
        );
        *tampered.body_mut() = axum::body::Body::from("{}");
        let response = app
            .clone()
            .oneshot(tampered)
            .await
            .expect("tampered request should execute");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        wait_for("the rejection vote and ignored activities", || {
            state.vote_queue.outcome_count(Outcome::Rejected) == 1
                && state.vote_queue.outcome_count(Outcome::Ignored) == ignored_types.len() as u64
        })
        .await;
        {
            let votes = captured_votes.lock().expect("captured votes lock poisoned");
            assert_eq!(votes.len(), 1);
            assert_eq!(votes[0].path, "reject");
            verify_vote(
                &votes[0],
                "ACTIVITY_TYPE_REJECT_ACTIVITY",
                &expected_public_key,
            );
        }

        let oversized = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/webhooks/turnkey/activity")
                    .body(axum::body::Body::from(vec![0; 1024 * 1024 + 1]))
                    .expect("oversized request should build"),
            )
            .await
            .expect("oversized request should execute");
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = oversized
            .into_body()
            .collect()
            .await
            .expect("response body should collect");
    }

    #[tokio::test]
    async fn acknowledges_before_the_vote_completes() {
        let key = SigningKey::from_bytes(&[12; 32]);
        let (base_url, votes, gate) = spawn_gated_turnkey_server(key.clone()).await;
        let state = state_for_test(base_url, fast_retries());
        let app = crate::router::router_with_state(state.clone());

        let response = app
            .oneshot(webhook_request(
                &key,
                "slow-vote",
                webhook_body(Some(&valid_aptos_transaction())),
            ))
            .await
            .expect("delivery should execute");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The vote request has reached Turnkey and is still in flight.
        wait_for("the vote request to reach Turnkey", || {
            votes.lock().expect("votes lock should succeed").len() == 1
        })
        .await;
        assert_eq!(state.vote_queue.outcome_count(Outcome::Approved), 0);

        gate.add_permits(1);
        wait_for("the held vote to complete", || {
            state.vote_queue.outcome_count(Outcome::Approved) == 1
        })
        .await;
    }

    #[tokio::test]
    async fn concurrent_duplicates_submit_one_vote() {
        let key = SigningKey::from_bytes(&[6; 32]);
        let (base_url, votes) = spawn_turnkey_server(key.clone()).await;
        let state = state_for_test(base_url, fast_retries());
        let app = crate::router::router_with_state(state.clone());
        let body = webhook_body(Some(&valid_aptos_transaction()));
        let first = app
            .clone()
            .oneshot(webhook_request(&key, "concurrent", body.clone()));
        let second = app.oneshot(webhook_request(&key, "concurrent", body));
        let (first, second) = tokio::join!(first, second);
        assert_eq!(
            first.expect("first delivery should execute").status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            second.expect("second delivery should execute").status(),
            StatusCode::NO_CONTENT
        );
        wait_for("the single vote", || {
            state.vote_queue.outcome_count(Outcome::Approved) == 1
        })
        .await;
        assert_eq!(state.vote_queue.outcome_count(Outcome::Duplicate), 1);
        assert_eq!(votes.lock().expect("votes lock should succeed").len(), 1);
    }

    #[tokio::test]
    async fn retryable_vote_failures_are_retried_by_the_worker() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let (base_url, votes) = spawn_turnkey_server_with_vote_statuses(
            key.clone(),
            vec![
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::OK,
            ],
        )
        .await;
        let state = state_for_test(base_url, fast_retries());
        let app = crate::router::router_with_state(state.clone());

        // The webhook is acknowledged even though the first two vote attempts fail.
        let response = app
            .oneshot(webhook_request(
                &key,
                "retry",
                webhook_body(Some(&valid_aptos_transaction())),
            ))
            .await
            .expect("delivery should execute");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        wait_for("the retried vote to land", || {
            state.vote_queue.outcome_count(Outcome::Approved) == 1
        })
        .await;
        assert_eq!(votes.lock().expect("votes lock should succeed").len(), 3);
        assert_eq!(state.vote_queue.vote_retry_count(), 2);
        assert_eq!(state.vote_queue.outcome_count(Outcome::VoteFailed), 0);
    }

    #[tokio::test]
    async fn failed_votes_are_counted_after_the_webhook_is_acknowledged() {
        // (upstream status, vote submissions expected with three attempts allowed)
        for (upstream, expected_attempts) in [
            (StatusCode::BAD_REQUEST, 1),
            (StatusCode::UNAUTHORIZED, 1),
            (StatusCode::FORBIDDEN, 1),
            (StatusCode::NOT_FOUND, 1),
            (StatusCode::CONFLICT, 1),
            (StatusCode::UNPROCESSABLE_ENTITY, 1),
            (StatusCode::REQUEST_TIMEOUT, 3),
            (StatusCode::TOO_MANY_REQUESTS, 3),
            (StatusCode::INTERNAL_SERVER_ERROR, 3),
            (StatusCode::BAD_GATEWAY, 3),
        ] {
            let key = SigningKey::from_bytes(&[11; 32]);
            let (base_url, votes) =
                spawn_turnkey_server_with_vote_statuses(key.clone(), vec![upstream]).await;
            let state = state_for_test(
                base_url,
                WorkerConfig {
                    max_attempts: 3,
                    ..fast_retries()
                },
            );
            let response = crate::router::router_with_state(state.clone())
                .oneshot(webhook_request(
                    &key,
                    "vote-status",
                    webhook_body(Some(&valid_aptos_transaction())),
                ))
                .await
                .expect("delivery should execute");
            assert_eq!(
                response.status(),
                StatusCode::NO_CONTENT,
                "upstream status: {upstream}"
            );
            wait_for("the failed vote to be counted", || {
                state.vote_queue.outcome_count(Outcome::VoteFailed) == 1
            })
            .await;
            assert_eq!(
                votes.lock().expect("votes lock should succeed").len(),
                expected_attempts,
                "upstream status: {upstream}"
            );
            assert_eq!(state.vote_queue.outcome_count(Outcome::Approved), 0);
        }
    }

    #[tokio::test]
    async fn full_queue_returns_retryable_status_and_accepts_the_redelivery() {
        let key = SigningKey::from_bytes(&[13; 32]);
        let (base_url, _votes, gate) = spawn_gated_turnkey_server(key.clone()).await;
        let state = state_for_test(
            base_url,
            WorkerConfig {
                queue_capacity: 1,
                max_concurrent_votes: 1,
                ..fast_retries()
            },
        );
        let app = crate::router::router_with_state(state.clone());
        let body = webhook_body(Some(&valid_aptos_transaction()));

        // One vote is held in flight, one activity waits for its slot, and one fills the queue.
        let mut accepted = 0_u64;
        let mut refused_event = None;
        for index in 0..4 {
            let event_id = format!("event-{index}");
            let response = app
                .clone()
                .oneshot(webhook_request(&key, &event_id, body.clone()))
                .await
                .expect("delivery should execute");
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                refused_event = Some(event_id);
                break;
            }
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            accepted += 1;
        }
        let refused_event = refused_event.expect("a delivery should find the queue full");
        assert_eq!(state.vote_queue.outcome_count(Outcome::QueueFull), 1);

        gate.add_permits(8);
        wait_for("the queued votes to drain", || {
            state.vote_queue.outcome_count(Outcome::Approved) == accepted
        })
        .await;

        // The refused event was not remembered, so its redelivery is processed, not deduplicated.
        let redelivery = app
            .oneshot(webhook_request(&key, &refused_event, body))
            .await
            .expect("redelivery should execute");
        assert_eq!(redelivery.status(), StatusCode::NO_CONTENT);
        wait_for("the redelivered event's vote", || {
            state.vote_queue.outcome_count(Outcome::Approved) == accepted + 1
        })
        .await;
        assert_eq!(state.vote_queue.outcome_count(Outcome::Duplicate), 0);
    }

    #[tokio::test]
    async fn jwks_failure_returns_retryable_status() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("listener has an address");
        let server = axum::Router::new().route(
            "/public/v1/discovery/webhooks/jwks",
            axum::routing::get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, server)
                .await
                .expect("server should run");
        });
        let key = SigningKey::from_bytes(&[8; 32]);
        let state = state_for_test(format!("http://{address}"), fast_retries());
        let response = crate::router::router_with_state(state)
            .oneshot(webhook_request(
                &key,
                "jwks-failure",
                webhook_body(Some(&valid_aptos_transaction())),
            ))
            .await
            .expect("delivery should execute");
        task.abort();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn signed_body_organization_mismatch_and_missing_fingerprint_do_not_vote() {
        let key = SigningKey::from_bytes(&[10; 32]);
        let (base_url, votes) = spawn_turnkey_server(key.clone()).await;
        let state = state_for_test(base_url, fast_retries());
        let app = crate::router::router_with_state(state.clone());
        let mut wrong_org = activity_fixture();
        wrong_org["organizationId"] = serde_json::json!("different-organization");
        let mut missing_fingerprint = activity_fixture();
        missing_fingerprint
            .as_object_mut()
            .expect("fixture is an object")
            .remove("fingerprint");
        let mut empty_fingerprint = activity_fixture();
        empty_fingerprint["fingerprint"] = serde_json::json!("");
        // A wrong organization fails verification; a missing fingerprint is authentic, so it
        // is acknowledged and counted as invalid by the worker.
        for (id, body, status) in [
            ("body-org-mismatch", wrong_org, StatusCode::UNAUTHORIZED),
            (
                "missing-fingerprint",
                missing_fingerprint,
                StatusCode::NO_CONTENT,
            ),
            (
                "empty-fingerprint",
                empty_fingerprint,
                StatusCode::NO_CONTENT,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(webhook_request(
                    &key,
                    id,
                    serde_json::to_vec(&body).expect("fixture should serialize"),
                ))
                .await
                .expect("delivery should execute");
            assert_eq!(response.status(), status);
        }
        wait_for("both fingerprint failures to be counted", || {
            state.vote_queue.outcome_count(Outcome::Invalid) == 2
        })
        .await;
        assert!(votes.lock().expect("votes lock should succeed").is_empty());
    }
}
