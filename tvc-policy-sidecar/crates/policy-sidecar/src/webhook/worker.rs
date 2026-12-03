//! Evaluate acknowledged activities and submit their votes outside the webhook request.
//!
//! Turnkey gives each webhook delivery attempt about 1.5 seconds and retries once, so the
//! handler only authenticates, deduplicates, and enqueues. Everything that can be slow
//! (policy evaluation, extra lookups, and the vote itself) runs here with its own retries.

use super::activity::{
    ActivityDecision, ActivityPayloadError, ActivityWebhookPayload, evaluate_activity,
};
use crate::turnkey_voter::{TurnkeyVoter, Vote};
use metrics::prometheus::{self, IntCounter, IntCounterVec, Opts, Registry};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Semaphore, mpsc};

/// Signed deliveries are only accepted within five minutes of their timestamp in either
/// direction, so a replay of one event ID cannot verify after this long.
const SEEN_EVENT_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Queue, concurrency, and retry limits for the vote worker.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WorkerConfig {
    /// Acknowledged activities waiting for a worker slot. A full queue returns `503`.
    pub(crate) queue_capacity: usize,
    /// Activities evaluated and voted on at the same time.
    pub(crate) max_concurrent_votes: usize,
    /// Vote submissions per activity, including the first.
    pub(crate) max_attempts: u32,
    /// Delay before the first retry; doubles after each attempt up to `max_backoff`.
    pub(crate) initial_backoff: Duration,
    /// Upper bound on the delay between attempts.
    pub(crate) max_backoff: Duration,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
            max_concurrent_votes: 16,
            max_attempts: 6,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(4),
        }
    }
}

/// What happened to one authenticated delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The event ID was already accepted; nothing was enqueued.
    Duplicate,
    /// The queue was full; the delivery was answered with `503`.
    QueueFull,
    /// The activity is outside this policy; no vote was cast.
    Ignored,
    /// The activity could not be evaluated or voted on as delivered.
    Invalid,
    /// An approval vote was accepted by Turnkey.
    Approved,
    /// A rejection vote was accepted by Turnkey.
    Rejected,
    /// The vote never landed: a terminal error, or retries ran out.
    VoteFailed,
}

impl Outcome {
    const ALL: [Self; 7] = [
        Self::Duplicate,
        Self::QueueFull,
        Self::Ignored,
        Self::Invalid,
        Self::Approved,
        Self::Rejected,
        Self::VoteFailed,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Duplicate => "duplicate",
            Self::QueueFull => "queue_full",
            Self::Ignored => "ignored",
            Self::Invalid => "invalid",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::VoteFailed => "vote_failed",
        }
    }
}

/// Counters that make a vote that never landed visible on `/metrics`.
#[derive(Clone)]
struct WorkerMetrics {
    outcomes: IntCounterVec,
    vote_retries: IntCounter,
}

impl WorkerMetrics {
    fn new() -> Result<Self, prometheus::Error> {
        let outcomes = IntCounterVec::new(
            Opts::new(
                "webhook_events_total",
                "Authenticated activity deliveries by final outcome",
            )
            .namespace("tvc"),
            &["outcome"],
        )?;
        // Export every outcome from the start so an alert on `vote_failed` has a zero baseline.
        for outcome in Outcome::ALL {
            outcomes.with_label_values(&[outcome.label()]);
        }
        let vote_retries = IntCounter::with_opts(
            Opts::new(
                "vote_retries_total",
                "Vote submissions retried after a retryable Turnkey API failure",
            )
            .namespace("tvc"),
        )?;
        Ok(Self {
            outcomes,
            vote_retries,
        })
    }

    fn record(&self, outcome: Outcome) {
        self.outcomes.with_label_values(&[outcome.label()]).inc();
    }
}

/// Event IDs accepted recently, oldest first.
#[derive(Default)]
struct SeenEvents {
    ids: HashSet<String>,
    order: VecDeque<(Instant, String)>,
}

impl SeenEvents {
    /// Record `event_id`, returning `false` when it was already present.
    fn insert(&mut self, event_id: &str, now: Instant) -> bool {
        while let Some((seen_at, _)) = self.order.front()
            && now.duration_since(*seen_at) >= SEEN_EVENT_LIFETIME
        {
            if let Some((_, expired)) = self.order.pop_front() {
                self.ids.remove(&expired);
            }
        }
        if !self.ids.insert(event_id.to_owned()) {
            return false;
        }
        self.order.push_back((now, event_id.to_owned()));
        true
    }

    fn remove(&mut self, event_id: &str) {
        if self.ids.remove(event_id) {
            self.order.retain(|(_, seen)| seen != event_id);
        }
    }
}

/// Result of offering a delivery to the queue.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Enqueued {
    /// The activity is queued and will be evaluated by the worker.
    Accepted,
    /// The event ID was already accepted; acknowledge without queueing again.
    Duplicate,
}

/// The queue is at capacity; ask Turnkey to redeliver.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct QueueFull;

/// Handle used by the webhook handler to hand activities to the worker.
#[derive(Clone)]
pub(crate) struct VoteQueue {
    sender: mpsc::Sender<ActivityWebhookPayload>,
    seen: Arc<Mutex<SeenEvents>>,
    metrics: WorkerMetrics,
}

impl VoteQueue {
    /// Start the worker on the current Tokio runtime and return its queue handle.
    pub(crate) fn spawn(
        voter: TurnkeyVoter,
        organization_id: String,
        config: WorkerConfig,
    ) -> Result<Self, prometheus::Error> {
        let metrics = WorkerMetrics::new()?;
        let (sender, receiver) = mpsc::channel(config.queue_capacity.max(1));
        let worker = Worker {
            voter,
            organization_id: Arc::from(organization_id),
            config,
            metrics: metrics.clone(),
        };
        tokio::spawn(worker.run(receiver));
        Ok(Self {
            sender,
            seen: Arc::new(Mutex::new(SeenEvents::default())),
            metrics,
        })
    }

    /// Expose the worker counters on `registry`.
    pub(crate) fn register_metrics(&self, registry: &Registry) -> Result<(), prometheus::Error> {
        registry.register(Box::new(self.metrics.outcomes.clone()))?;
        registry.register(Box::new(self.metrics.vote_retries.clone()))
    }

    /// Queue an authenticated activity unless its event ID was already accepted.
    ///
    /// This never waits: the caller is inside the webhook request and must answer quickly.
    pub(super) fn enqueue(
        &self,
        event_id: &str,
        activity: ActivityWebhookPayload,
    ) -> Result<Enqueued, QueueFull> {
        // Turnkey redelivers with the same `X-Turnkey-Event-Id`, so one event votes once.
        // The lock is held until the activity is queued, so a concurrent delivery of the same
        // event is only acknowledged as a duplicate once the first one is in the queue.
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if !seen.insert(event_id, Instant::now()) {
            self.metrics.record(Outcome::Duplicate);
            return Ok(Enqueued::Duplicate);
        }
        if self.sender.try_send(activity).is_err() {
            // Forget the event so the redelivery prompted by the 503 is not dropped as a duplicate.
            seen.remove(event_id);
            self.metrics.record(Outcome::QueueFull);
            return Err(QueueFull);
        }
        Ok(Enqueued::Accepted)
    }

    #[cfg(test)]
    pub(crate) fn outcome_count(&self, outcome: Outcome) -> u64 {
        self.metrics
            .outcomes
            .with_label_values(&[outcome.label()])
            .get()
    }

    #[cfg(test)]
    pub(crate) fn vote_retry_count(&self) -> u64 {
        self.metrics.vote_retries.get()
    }
}

#[derive(Clone)]
struct Worker {
    voter: TurnkeyVoter,
    organization_id: Arc<str>,
    config: WorkerConfig,
    metrics: WorkerMetrics,
}

impl Worker {
    async fn run(self, mut receiver: mpsc::Receiver<ActivityWebhookPayload>) {
        let slots = Arc::new(Semaphore::new(self.config.max_concurrent_votes.max(1)));
        while let Some(activity) = receiver.recv().await {
            let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
                break;
            };
            let worker = self.clone();
            tokio::spawn(async move {
                worker.process(activity).await;
                drop(slot);
            });
        }
    }

    /// Evaluate one activity and submit its vote, retrying retryable Turnkey failures.
    async fn process(&self, activity: ActivityWebhookPayload) {
        // Extension point: fetch the full activity or call a chain RPC here. The webhook was
        // acknowledged before this ran, so slow lookups do not count against delivery time.
        let decision = match evaluate_activity(&activity) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!(activity_id = %activity.id, %error, "invalid activity payload; no vote cast");
                self.metrics.record(Outcome::Invalid);
                return;
            }
        };
        let (vote, outcome) = match &decision {
            ActivityDecision::Approve(reason) => {
                tracing::info!(activity_id = %activity.id, %reason, "approving Turnkey activity");
                (Vote::Approve, Outcome::Approved)
            }
            ActivityDecision::Reject(reason) => {
                tracing::info!(activity_id = %activity.id, %reason, "rejecting Turnkey activity");
                (Vote::Reject, Outcome::Rejected)
            }
            ActivityDecision::Ignore(reason) => {
                tracing::info!(activity_id = %activity.id, %reason, "ignoring Turnkey activity");
                self.metrics.record(Outcome::Ignored);
                return;
            }
        };
        let Some(fingerprint) = activity
            .fingerprint
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            let error = ActivityPayloadError::MissingFingerprint;
            tracing::warn!(activity_id = %activity.id, %error, "invalid activity payload; no vote cast");
            self.metrics.record(Outcome::Invalid);
            return;
        };

        let mut attempt = 1_u32;
        let mut backoff = self.config.initial_backoff;
        loop {
            // Each attempt is stamped with a fresh timestamp.
            let submitted = match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(now) => {
                    self.voter
                        .submit(&self.organization_id, fingerprint, now.as_millis(), vote)
                        .await
                }
                Err(error) => {
                    tracing::error!(activity_id = %activity.id, %error, "system clock error; vote not submitted");
                    self.metrics.record(Outcome::VoteFailed);
                    return;
                }
            };
            match submitted {
                Ok(()) => {
                    tracing::info!(activity_id = %activity.id, attempt, "Turnkey vote submitted");
                    self.metrics.record(outcome);
                    return;
                }
                Err(error) if error.is_retryable() && attempt < self.config.max_attempts => {
                    tracing::warn!(activity_id = %activity.id, attempt, %error, "Turnkey vote failed; retrying");
                    self.metrics.vote_retries.inc();
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(self.config.max_backoff);
                    attempt += 1;
                }
                Err(error) => {
                    // Turnkey will not redeliver an acknowledged event, so this is the only
                    // record that the activity is still waiting on this app's vote.
                    tracing::error!(activity_id = %activity.id, attempt, %error, "Turnkey vote was not submitted");
                    self.metrics.record(Outcome::VoteFailed);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_events_expire_and_can_be_forgotten() {
        let start = Instant::now();
        let mut seen = SeenEvents::default();
        assert!(seen.insert("event", start));
        assert!(!seen.insert("event", start + Duration::from_secs(1)));

        seen.remove("event");
        assert!(seen.order.is_empty());
        assert!(seen.insert("event", start + Duration::from_secs(2)));

        let later = start + Duration::from_secs(2) + SEEN_EVENT_LIFETIME;
        assert!(seen.insert("other", later));
        assert!(seen.insert("event", later));
        assert_eq!(seen.order.len(), 2);
    }
}
