use async_trait::async_trait;

use crate::{Result, VkdError, Wire};

/// A dictionary label, as opaque bytes.
pub type Label = Vec<u8>;
/// A dictionary value, as opaque bytes.
pub type Value = Vec<u8>;

/// The verifier side of a key directory: its commitment, proof types, and
/// the checks a client and an auditor run.
///
/// Generic code built on this trait never looks inside these types. It
/// only needs their canonical encodings ([`Wire`]), a commitment's epoch,
/// and which past commitments a history proof is checked against.
///
/// Audit verification is `async` because some directories (AKD) verify
/// audits with parallel tasks on the async runtime.
#[async_trait]
pub trait VkdScheme: Send + Sync + 'static {
    /// What the directory publishes each epoch. It must carry its epoch.
    type Commitment: Clone + Send + Sync + std::fmt::Debug + Wire;
    /// Public verification parameters (VRF key, SRS verifier key, ...).
    type PublicParams: Clone + Send + Sync;
    /// Proves the current value of one label.
    type LookupProof: Clone + Send + Sync + Wire;
    /// Parameters of a history query (e.g. AKD's `HistoryParams`, or how
    /// many recent value changes an Aegon history shows).
    type HistoryParams: Clone + Send + Sync + Wire;
    /// Proves something about one label across epochs.
    type HistoryProof: Clone + Send + Sync + Wire;
    /// Proves one epoch transition is valid.
    type AuditProof: Clone + Send + Sync + Wire;
    /// Whatever an auditor carries from one epoch to the next (Aegon's
    /// Fiat-Shamir chain); `()` for stateless audits such as AKD's.
    type AuditorState: Clone + Send + Sync;

    /// The epoch a commitment is for.
    fn commitment_epoch(c: &Self::Commitment) -> u64;

    /// Initial auditor state, given the commitment the auditor starts from.
    fn new_auditor_state(pp: &Self::PublicParams, start: &Self::Commitment) -> Self::AuditorState;

    /// Checks a lookup proof against `c` and returns the value it proves.
    fn verify_lookup(
        pp: &Self::PublicParams,
        c: &Self::Commitment,
        label: &[u8],
        proof: &Self::LookupProof,
    ) -> Result<Value>;

    /// The epochs whose commitments [`VkdScheme::verify_history`] needs, in
    /// ascending order. The last one must be `current_epoch`.
    fn history_epochs(proof: &Self::HistoryProof, current_epoch: u64) -> Vec<u64>;

    /// Checks a history proof against the commitments at
    /// [`VkdScheme::history_epochs`], given in the same order.
    ///
    /// `requested` is the query the client asked for. The proof must answer
    /// exactly that query: a server may not substitute a narrower one (e.g.
    /// only the latest version when the complete history was requested).
    fn verify_history(
        pp: &Self::PublicParams,
        commitments: &[Self::Commitment],
        label: &[u8],
        requested: &Self::HistoryParams,
        proof: &Self::HistoryProof,
    ) -> Result<()>;

    /// Checks that `next` (epoch `e + 1`) validly follows `prev` (epoch `e`).
    async fn verify_audit(
        pp: &Self::PublicParams,
        state: &mut Self::AuditorState,
        prev: &Self::Commitment,
        next: &Self::Commitment,
        proof: &Self::AuditProof,
    ) -> Result<()>;

    /// Checks several independent transitions at once (a sharded auditor's
    /// shards, for one global epoch): `Ok` iff [`VkdScheme::verify_audit`]
    /// accepts each. On success every state has advanced; on failure the
    /// states are unspecified. The default checks them one by one; a scheme
    /// may instead check them together (IronDict batches its openings).
    async fn verify_audits(
        pp: &Self::PublicParams,
        items: Vec<(
            &mut Self::AuditorState,
            &Self::Commitment,
            &Self::Commitment,
            &Self::AuditProof,
        )>,
    ) -> Result<()> {
        for (i, (state, prev, next, proof)) in items.into_iter().enumerate() {
            Self::verify_audit(pp, state, prev, next, proof)
                .await
                .map_err(|e| VkdError::verify(format!("transition {i}: {e}")))?;
        }
        Ok(())
    }
}

/// The server side of a key directory.
///
/// Methods take `&self` so a directory can serve lookups concurrently, and
/// so an implementation can equally be a client for a remote server.
#[async_trait]
pub trait VkdServer: Send + Sync + 'static {
    /// The scheme this directory's proofs belong to.
    type Scheme: VkdScheme;

    /// Public parameters clients and auditors need.
    fn public_params(&self) -> <Self::Scheme as VkdScheme>::PublicParams;

    /// Applies `updates` (new labels or new values) as one epoch and returns
    /// the new commitment, whose epoch is the previous one plus one.
    /// An empty batch is valid and still advances the epoch.
    ///
    /// Labels are immutable: once registered, a label stays in the
    /// directory forever, bound to the same owner. There is no deletion or
    /// renaming; an update to an existing label changes only its value.
    async fn publish(
        &self,
        updates: Vec<(Label, Value)>,
    ) -> Result<<Self::Scheme as VkdScheme>::Commitment>;

    /// The current commitment.
    async fn commitment(&self) -> Result<<Self::Scheme as VkdScheme>::Commitment>;

    /// Proves the current value of `label`.
    async fn lookup(&self, label: &[u8]) -> Result<<Self::Scheme as VkdScheme>::LookupProof>;

    /// Answers a history query for `label`.
    async fn history(
        &self,
        label: &[u8],
        params: &<Self::Scheme as VkdScheme>::HistoryParams,
    ) -> Result<<Self::Scheme as VkdScheme>::HistoryProof>;

    /// Proves the transition from epoch `prev_epoch` to `prev_epoch + 1`.
    async fn audit(&self, prev_epoch: u64) -> Result<<Self::Scheme as VkdScheme>::AuditProof>;

    /// Server-side compute time of the most recent call, if the
    /// implementation measures it (e.g. a client for a remote server that
    /// reports it). Exact only when calls are not concurrent.
    fn last_server_ns(&self) -> Option<u64> {
        None
    }

    /// The most recent lookup, history, fast-forward or publish call's server time by named part
    /// (e.g. `label.open_ns`), if the implementation breaks it down. Exact
    /// only when calls are not concurrent.
    fn last_server_breakdown(&self) -> Vec<(String, u64)> {
        Vec::new()
    }

    /// Resource statistics by name (e.g. bytes of history kept on disk),
    /// for benchmarks. Meant to be read between measurements, not during.
    async fn server_stats(&self) -> Vec<(String, u64)> {
        Vec::new()
    }
}

/// Fast-forward verification (optional; Aegon supports it, AKD and IronDict
/// do not): one proof that a commitment is reached from the directory's
/// genesis through valid epochs only, so a client that was offline checks
/// one proof instead of auditing every epoch.
///
/// The chain is the directory's own: a sharded deployment has one per
/// shard, and a client checks only its own shard's.
#[async_trait]
pub trait FastForwardScheme: VkdScheme {
    /// Proves a commitment follows from genesis.
    type FastForwardProof: Clone + Send + Sync + Wire;

    /// Checks that `c` is reached from genesis through valid epochs.
    async fn fast_forward_verify(
        pp: &Self::PublicParams,
        c: &Self::Commitment,
        proof: &Self::FastForwardProof,
    ) -> Result<()>;
}

/// The server side of [`FastForwardScheme`].
#[async_trait]
pub trait FastForwardServer: VkdServer<Scheme: FastForwardScheme> {
    /// Proves the commitment of `epoch` follows from genesis.
    async fn fast_forward_prove(
        &self,
        epoch: u64,
    ) -> Result<<Self::Scheme as FastForwardScheme>::FastForwardProof>;
}
