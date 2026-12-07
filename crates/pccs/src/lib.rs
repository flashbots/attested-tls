#[cfg(test)]
use std::sync::OnceLock;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        RwLock,
        Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use dcap_qvl::{
    QuoteCollateralV3,
    collateral::CollateralClient,
    configs::DefaultConfig,
    http::{HttpClient as DcapHttpClient, HttpResponse},
    tcb_info::TcbInfo,
};
use reqwest::{
    Url,
    header::{HeaderValue, InvalidHeaderValue},
    redirect::Policy,
};
use rustls::{ClientConfig, ConfigBuilder, WantsVerifier, crypto::aws_lc_rs};
use rustls_platform_verifier::BuilderVerifierExt;
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Duration, sleep},
};
use tracing::debug;
use x509_parser::{prelude::FromDer, revocation_list::CertificateRevocationList};

#[cfg(test)]
static TEST_CRYPTO_PROVIDER: OnceLock<()> = OnceLock::new();

#[cfg(test)]
fn install_test_crypto_provider() {
    TEST_CRYPTO_PROVIDER.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// For fetching collateral directly from Intel
pub const PCS_URL: &str = "https://api.trustedservices.intel.com";
/// Header used to authenticate requests to Intel PCS.
const PCS_SUBSCRIPTION_KEY_HEADER: &str = "Ocp-Apim-Subscription-Key";
/// How long before expiry to refresh collateral
const REFRESH_MARGIN_SECS: i64 = 300;
/// How long to wait before retrying when failing to fetch collateral
const REFRESH_RETRY_SECS: u64 = 60;
/// Timeout for PCCS HTTP requests.
const PCCS_HTTP_TIMEOUT_SECS: u64 = 180;
/// Fail promptly when a collateral service cannot be reached.
const PCCS_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How many collateral fetches to perform concurrently during initial
/// pre-warm
const STARTUP_PREWARM_CONCURRENCY: usize = 8;

/// Service from which DCAP collateral is fetched.
#[derive(Clone, PartialEq, Eq)]
pub enum CollateralSource {
    /// Intel PCS. A subscription key lifts the anonymous rate limit.
    IntelPcs { subscription_key: Option<String> },
    /// Any PCCS-compatible service, such as a self-hosted instance or local
    /// sidecar.
    Pccs { url: String },
}

impl std::fmt::Debug for CollateralSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IntelPcs { subscription_key } => f
                .debug_struct("IntelPcs")
                .field("subscription_key_configured", &subscription_key.is_some())
                .finish(),
            Self::Pccs { url } => f.debug_struct("Pccs").field("url", url).finish(),
        }
    }
}

/// Whether and how [`Pccs`] keeps an in-process collateral cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachePolicy {
    /// No in-process cache. Every asynchronous lookup goes directly to the
    /// configured endpoint.
    Passthrough,
    /// Start with an empty cache and fill it on demand.
    OnDemand,
    /// Fill the cache at construction, then refresh it proactively.
    Prewarmed,
}

type SharedCollateralClient = CollateralClient<DefaultConfig, SharedReqwestHttp>;

/// DCAP collateral source with optional caching and background refresh.
///
/// With [`Pccs::new`], the application must install a
/// process-level rustls [crypto provider] before collateral can be fetched,
/// e.g. `rustls::crypto::aws_lc_rs::default_provider().install_default()`.
/// Without one, fetches fail with [`PccsError::MissingCryptoProvider`].
/// [`Pccs::new_with_hybrid_tls`] uses its own provider.
///
/// [crypto provider]: https://github.com/rustls/rustls#cryptography-providers
#[derive(Clone)]
pub struct Pccs {
    /// The URL of the service used to fetch collateral (PCS / PCCS)
    url: String,
    /// HTTP client used for FMSPC fetches
    http_client: SharedReqwestHttp,
    /// HTTP client for collateral fetches
    collateral_client: SharedCollateralClient,
    /// An internal cache if configured
    inner: Option<PccsInner>,
}

#[derive(Clone)]
struct PccsInner {
    /// The internal cache
    cache: Arc<RwLock<HashMap<PccsInput, CacheEntry>>>,
    /// Dedupes one-shot background refreshes for cache misses
    pending_refreshes: Arc<RwLock<HashSet<PccsInput>>>,
    /// The state of the initial pre-warm fetch
    prewarm_stats: Arc<PrewarmStats>,
    /// Completion signal for startup pre-warm, shared across all clones
    prewarm_outcome_tx: Option<watch::Sender<Option<PrewarmOutcome>>>,
}

impl std::fmt::Debug for Pccs {
    /// Formats PCCS config for debug output without exposing cache
    /// internals
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pccs").field("url", &self.url).finish_non_exhaustive()
    }
}

impl Pccs {
    /// Creates a collateral client with the requested source and cache
    /// policy.
    ///
    /// Constructing [`CachePolicy::Prewarmed`] immediately spawns its
    /// initial fetch task and therefore requires an active Tokio
    /// runtime.
    pub fn new(source: CollateralSource, cache: CachePolicy) -> Self {
        Self::new_with_transport(source, cache, None)
    }

    /// Fetches collateral only over HTTPS with TLS 1.3 and X25519MLKEM768.
    /// Each remote endpoint must support the hybrid group, including any
    /// endpoint reached through an HTTPS redirect.
    pub fn new_with_hybrid_tls(source: CollateralSource, cache: CachePolicy) -> Self {
        let tls = hybrid_tls_builder()
            .with_platform_verifier()
            .expect("failed to configure platform certificate verification")
            .with_no_client_auth();
        Self::new_with_transport(source, cache, Some(tls))
    }

    fn new_with_transport(
        source: CollateralSource,
        cache: CachePolicy,
        hybrid_tls: Option<ClientConfig>,
    ) -> Self {
        let (url, subscription_key) = match source {
            CollateralSource::IntelPcs { subscription_key } => {
                (PCS_URL.to_string(), subscription_key)
            }
            CollateralSource::Pccs { url } => (url, None),
        };
        Self::new_with_endpoint(url, subscription_key, cache, hybrid_tls)
    }

    fn new_with_endpoint(
        url: String,
        subscription_key: Option<String>,
        cache: CachePolicy,
        hybrid_tls: Option<ClientConfig>,
    ) -> Self {
        let url = url
            .trim_end_matches('/')
            .trim_end_matches("/sgx/certification/v4")
            .trim_end_matches("/tdx/certification/v4")
            .to_string();
        let http_client = SharedReqwestHttp::new(&url, subscription_key, hybrid_tls);
        let collateral_client = CollateralClient::new(http_client.clone(), url.clone());

        match cache {
            CachePolicy::Passthrough => Self { url, http_client, collateral_client, inner: None },
            CachePolicy::OnDemand => Self {
                url,
                http_client,
                collateral_client,
                inner: Some(PccsInner {
                    cache: RwLock::new(HashMap::new()).into(),
                    pending_refreshes: RwLock::new(HashSet::new()).into(),
                    prewarm_stats: Arc::new(PrewarmStats::default()),
                    prewarm_outcome_tx: None,
                }),
            },
            CachePolicy::Prewarmed => {
                let (prewarm_outcome_tx, _) = watch::channel(None);

                let pccs = Self {
                    url,
                    http_client,
                    collateral_client,
                    inner: Some(PccsInner {
                        cache: RwLock::new(HashMap::new()).into(),
                        pending_refreshes: RwLock::new(HashSet::new()).into(),
                        prewarm_stats: Arc::new(PrewarmStats::default()),
                        prewarm_outcome_tx: Some(prewarm_outcome_tx),
                    }),
                };

                // Start filling the cache right away
                let pccs_for_prewarm = pccs.clone();
                tokio::spawn(async move {
                    let outcome = pccs_for_prewarm.startup_prewarm_all_tdx().await;
                    pccs_for_prewarm.finish_prewarm(outcome);
                });

                pccs
            }
        }
    }

    /// Returns whether this PCCS fetches collateral directly without an
    /// internal cache.
    pub fn is_passthrough(&self) -> bool {
        self.inner.is_none()
    }

    /// Waits for the initial pre-warm to complete.
    ///
    /// Returns [`PccsError::PrewarmDisabled`] for
    /// [`CachePolicy::Passthrough`] and [`CachePolicy::OnDemand`]. A
    /// successful result means the initial pre-warm
    /// completed; individual collateral fetches may still have failed, as
    /// reported in [`PrewarmSummary`].
    pub async fn ready(&self) -> Result<PrewarmSummary, PccsError> {
        if let Some(ref inner) = self.inner &&
            let Some(prewarm_outcome_tx) = &inner.prewarm_outcome_tx
        {
            let mut outcome_rx = prewarm_outcome_tx.subscribe();
            loop {
                if let Some(outcome) = outcome_rx.borrow_and_update().clone() {
                    return match outcome {
                        PrewarmOutcome::Ready(summary) => Ok(summary),
                        PrewarmOutcome::Failed(message) => Err(PccsError::PrewarmFailed(message)),
                    };
                }
                if outcome_rx.changed().await.is_err() {
                    return Err(PccsError::PrewarmSignalClosed);
                }
            }
        }
        Err(PccsError::PrewarmDisabled)
    }

    /// Fetches collateral, using the internal cache when configured.
    /// Passthrough always fetches from the configured endpoint.
    ///
    /// Returns collateral together with a flag indicating whether it is
    /// freshly fetched (`true`) or from the cache (`false`). Passthrough
    /// always returns `true`.
    pub async fn get_collateral(
        &self,
        fmspc: String,
        ca: &'static str,
        now: u64,
    ) -> Result<(QuoteCollateralV3, bool), PccsError> {
        let now = i64::try_from(now).map_err(|_| PccsError::TimeStampExceedsI64)?;
        let Some(inner) = &self.inner else {
            let collateral = fetch_collateral(&self.collateral_client, fmspc, ca).await?;
            extract_next_update(&collateral, now)?;
            return Ok((collateral, true));
        };

        let cache_key = PccsInput::new(fmspc.clone(), ca);

        {
            let cache = inner.cache.read().map_err(|_| PccsError::CachePoisoned)?;
            if let Some(entry) = cache.get(&cache_key) {
                if now < entry.next_update {
                    return Ok((entry.collateral.clone(), false));
                }
                tracing::warn!(
                    fmspc,
                    next_update = entry.next_update,
                    now,
                    "Cached collateral expired, refreshing from PCCS"
                );
            }
        }

        let collateral = fetch_collateral(&self.collateral_client, fmspc.clone(), ca).await?;
        let next_update = extract_next_update(&collateral, now)?;

        {
            let mut cache = inner.cache.write().map_err(|_| PccsError::CachePoisoned)?;
            if let Some(existing) = cache.get(&cache_key) &&
                now < existing.next_update
            {
                return Ok((existing.collateral.clone(), false));
            }

            upsert_cache_entry(&mut cache, cache_key.clone(), collateral.clone(), next_update);
        }
        self.ensure_refresh_task(&cache_key);
        Ok((collateral, true))
    }

    /// A synchronous method to get collateral from the cache.
    ///
    /// With [`CachePolicy::Passthrough`], this returns
    /// [`PccsError::CacheDisabled`]
    /// because a synchronous call cannot perform the required asynchronous
    /// fetch.
    ///
    /// If the requested collateral is not present in the cache, this will
    /// return an error rather than waiting to fetch it.  But it does
    /// begin fetching it in a background task.
    ///
    /// If the collateral is out of date, this will log a warning and return
    /// it anyway on a best-effort basis.
    pub fn get_collateral_sync(
        &self,
        fmspc: String,
        ca: &'static str,
        now: u64,
    ) -> Result<QuoteCollateralV3, PccsError> {
        let Some(inner) = &self.inner else {
            return Err(PccsError::CacheDisabled);
        };

        let now = i64::try_from(now).map_err(|_| PccsError::TimeStampExceedsI64)?;
        let cache_key = PccsInput::new(fmspc.clone(), ca);
        let cache = inner.cache.read().map_err(|_| PccsError::CachePoisoned)?;
        if let Some(entry) = cache.get(&cache_key) {
            if now >= entry.next_update {
                let collateral = entry.collateral.clone();
                tracing::warn!(
                    fmspc,
                    next_update = entry.next_update,
                    now,
                    "Cached collateral expired"
                );
                drop(cache);

                // Start a background task to renew
                let pccs = self.clone();
                tokio::spawn(async move {
                    pccs.ensure_refresh_task(&cache_key);
                });

                return Ok(collateral);
            }
            Ok(entry.collateral.clone())
        } else {
            drop(cache);
            self.spawn_background_refresh_for_cache_miss(cache_key.clone());
            Err(PccsError::NoCollateralForFmspc(format!("{cache_key:?}")))
        }
    }

    /// Fetches fresh collateral, overwrites cache, and ensures proactive
    /// refresh is scheduled
    async fn refresh_collateral(
        &self,
        fmspc: String,
        ca: &'static str,
    ) -> Result<QuoteCollateralV3, PccsError> {
        let Some(inner) = &self.inner else {
            return fetch_collateral(&self.collateral_client, fmspc, ca).await;
        };

        let now = unix_now()?;
        let collateral = fetch_collateral(&self.collateral_client, fmspc.clone(), ca).await?;
        let next_update = extract_next_update(&collateral, now)?;
        let cache_key = PccsInput::new(fmspc, ca);

        {
            let mut cache = inner.cache.write().map_err(|_| PccsError::CachePoisoned)?;
            upsert_cache_entry(&mut cache, cache_key.clone(), collateral.clone(), next_update);
        }
        self.ensure_refresh_task(&cache_key);
        Ok(collateral)
    }

    /// Starts a background refresh loop for a cache key when no task is
    /// active
    fn ensure_refresh_task(&self, cache_key: &PccsInput) {
        let Some(inner) = &self.inner else {
            return;
        };
        let Ok(mut cache) = inner.cache.write() else {
            tracing::warn!("PCCS cache lock poisoned, cannot ensure refresh task");
            return;
        };
        let Some(entry) = cache.get_mut(cache_key) else {
            return;
        };
        if entry.refresh_task.is_some() {
            return;
        }

        let weak_cache = Arc::downgrade(&inner.cache);
        let key = cache_key.clone();
        let collateral_client = self.collateral_client.clone();
        entry.refresh_task = Some(tokio::spawn(async move {
            refresh_loop(weak_cache, collateral_client, key).await;
        }));
    }

    /// Starts a one-shot background fetch to populate a missing cache entry
    fn spawn_background_refresh_for_cache_miss(&self, cache_key: PccsInput) {
        let Some(inner) = &self.inner else {
            return;
        };
        {
            let Ok(mut pending_refreshes) = inner.pending_refreshes.write() else {
                tracing::warn!("PCCS pending-refresh lock poisoned, cannot start sync refresh");
                return;
            };
            if !pending_refreshes.insert(cache_key.clone()) {
                return;
            }
        }

        let pccs = self.clone();
        tokio::spawn(async move {
            let result = pccs
                .refresh_collateral(
                    cache_key.fmspc.clone(),
                    ca_as_static(&cache_key.ca).expect("unsupported CA in pending refresh"),
                )
                .await;

            if let Err(err) = result {
                tracing::warn!(
                    fmspc = cache_key.fmspc,
                    ca = cache_key.ca,
                    error = %err,
                    "Sync-triggered PCCS cache repair failed"
                );
            }

            // Always clear the dedupe marker so a later sync miss can
            // retry if this repair attempt failed.
            let Some(inner) = &pccs.inner else {
                return;
            };
            if let Ok(mut pending_refreshes) = inner.pending_refreshes.write() {
                pending_refreshes.remove(&cache_key);
            } else {
                tracing::warn!("PCCS pending-refresh lock poisoned during cleanup");
            }
        });
    }

    /// Pre-provisions TDX collateral for discovered FMSPC values to reduce
    /// hot-path fetches
    async fn startup_prewarm_all_tdx(&self) -> PrewarmOutcome {
        let Some(inner) = &self.inner else {
            return PrewarmOutcome::Failed("PCCS cache is disabled".to_string());
        };

        // First get all FMSPCs
        let fmspcs = match self.fetch_fmspcs().await {
            Ok(fmspcs) => fmspcs,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Failed to fetch FMSPC list for startup pre-provision; continuing \
                     without a warm cache — collateral is fetched on demand"
                );
                return PrewarmOutcome::Failed(format!(
                    "Failed to fetch FMSPC list for prewarm: {e}"
                ));
            }
        };
        inner.prewarm_stats.discovered_fmspcs.store(fmspcs.len(), Ordering::SeqCst);

        if fmspcs.is_empty() {
            tracing::warn!("No FMSPC entries returned during startup pre-provision");
            return PrewarmOutcome::Ready(inner.prewarm_stats.snapshot());
        }

        // For each FMSPC, get the 'processor' and 'platform' collateral
        // concurrently
        let semaphore = Arc::new(Semaphore::new(STARTUP_PREWARM_CONCURRENCY));
        let mut join_set = JoinSet::new();
        for entry in fmspcs {
            for ca in ["processor", "platform"] {
                let permit = semaphore.clone().acquire_owned().await;
                let Ok(permit) = permit else {
                    continue;
                };
                inner.prewarm_stats.attempted.fetch_add(1, Ordering::SeqCst);
                let pccs = self.clone();
                let fmspc = entry.fmspc.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    let result = pccs.refresh_collateral(fmspc.clone(), ca).await;
                    Ok::<(String, &'static str, Result<(), PccsError>), PccsError>((
                        fmspc,
                        ca,
                        result.map(|_| ()),
                    ))
                });
            }
        }

        // Collect results
        let mut successes = 0usize;
        let mut failures = 0usize;
        while let Some(task_result) = join_set.join_next().await {
            match task_result {
                Ok(Ok((fmspc, ca, Ok(())))) => {
                    successes += 1;
                    debug!("Successfully cached: {fmspc} {ca}");
                    inner.prewarm_stats.successes.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Ok((fmspc, ca, Err(e)))) => {
                    failures += 1;
                    inner.prewarm_stats.failures.fetch_add(1, Ordering::SeqCst);
                    tracing::debug!(
                        fmspc,
                        ca,
                        error = %e,
                        "Startup pre-provision: FMSPC/CA not cached:"
                    );
                }
                Ok(Err(e)) => {
                    failures += 1;
                    inner.prewarm_stats.failures.fetch_add(1, Ordering::SeqCst);
                    tracing::debug!(error = %e, "Startup pre-provision task failed");
                }
                Err(e) => {
                    failures += 1;
                    inner.prewarm_stats.failures.fetch_add(1, Ordering::SeqCst);
                    tracing::debug!(error = %e, "Startup pre-provision join error");
                }
            }
        }
        tracing::info!(
            discovered_fmspcs = inner.prewarm_stats.discovered_fmspcs.load(Ordering::SeqCst),
            attempted = inner.prewarm_stats.attempted.load(Ordering::SeqCst),
            successes,
            failures,
            "Completed PCCS startup pre-provisioning for TDX collateral"
        );
        PrewarmOutcome::Ready(inner.prewarm_stats.snapshot())
    }

    fn finish_prewarm(&self, outcome: PrewarmOutcome) {
        let Some(inner) = &self.inner else {
            return;
        };
        if let Some(prewarm_outcome_tx) = &inner.prewarm_outcome_tx {
            inner.prewarm_stats.completed.store(true, Ordering::SeqCst);
            let _ = prewarm_outcome_tx.send(Some(outcome));
        }
    }

    /// Fetches available FMSPC entries from configured PCCS/PCS endpoint
    async fn fetch_fmspcs(&self) -> Result<Vec<FmspcEntry>, PccsError> {
        #[cfg(test)]
        install_test_crypto_provider();

        // Without a process-level crypto provider, building the reqwest
        // client panics; error instead, so the pre-warm task logs a warning
        // rather than dumping a panic backtrace.
        if !self.http_client.hybrid_tls && rustls::crypto::CryptoProvider::get_default().is_none() {
            return Err(PccsError::MissingCryptoProvider);
        }

        let url = format!("{}/sgx/certification/v4/fmspcs", self.url);
        let response = self.http_client.request(&url)?.send().await?;
        if !response.status().is_success() {
            return Err(PccsError::FmspcFetch(response.status()));
        }
        let body = response.text().await?;
        let entries: Vec<FmspcEntry> = serde_json::from_str(&body)?;
        Ok(entries)
    }
}

fn hybrid_tls_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("AWS-LC supports TLS 1.3 with X25519MLKEM768")
}

/// An HTTP client shared used by [CollateralClient] and to fetch FMSPCs
/// during pre-warm
#[derive(Clone)]
struct SharedReqwestHttp {
    client: reqwest::Client,
    authenticated_client: Option<reqwest::Client>,
    subscription_key_origin: Option<Url>,
    subscription_key: Option<String>,
    hybrid_tls: bool,
}

impl SharedReqwestHttp {
    fn new(
        base_url: &str,
        subscription_key: Option<String>,
        hybrid_tls: Option<ClientConfig>,
    ) -> Self {
        let subscription_key_origin =
            subscription_key.as_ref().and_then(|_| Url::parse(base_url).ok());
        let client_builder = || {
            let builder = reqwest::Client::builder()
                .connect_timeout(PCCS_HTTP_CONNECT_TIMEOUT)
                .timeout(Duration::from_secs(PCCS_HTTP_TIMEOUT_SECS));
            match &hybrid_tls {
                Some(tls) => builder.https_only(true).tls_backend_preconfigured(tls.clone()),
                None => builder,
            }
        };
        let authenticated_client = subscription_key.as_ref().map(|_| {
            client_builder()
                .redirect(Policy::custom(|attempt| {
                    let same_origin_redirect = attempt
                        .previous()
                        .last()
                        .is_some_and(|previous| same_origin(previous, attempt.url()));
                    if !same_origin_redirect {
                        attempt.stop()
                    } else if attempt.previous().len() > 10 {
                        attempt.error("too many redirects")
                    } else {
                        attempt.follow()
                    }
                }))
                .build()
                .expect("failed to build authenticated HTTP client")
        });

        Self {
            client: client_builder().build().expect("failed to build HTTP client"),
            authenticated_client,
            subscription_key_origin,
            subscription_key,
            hybrid_tls: hybrid_tls.is_some(),
        }
    }

    fn request(&self, url: &str) -> Result<reqwest::RequestBuilder, InvalidHeaderValue> {
        let Some(subscription_key) = &self.subscription_key else {
            return Ok(self.client.get(url));
        };
        let authenticated_request = Url::parse(url)
            .ok()
            .zip(self.subscription_key_origin.as_ref())
            .is_some_and(|(url, origin)| same_origin(&url, origin));
        if !authenticated_request {
            return Ok(self.client.get(url));
        }

        let request = self
            .authenticated_client
            .as_ref()
            .expect("subscription key client should be configured")
            .get(url);

        let mut header = HeaderValue::from_bytes(subscription_key.as_bytes())?;
        header.set_sensitive(true);
        Ok(request.header(PCS_SUBSCRIPTION_KEY_HEADER, header))
    }
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme() &&
        left.host_str() == right.host_str() &&
        left.port_or_known_default() == right.port_or_known_default()
}

impl DcapHttpClient for SharedReqwestHttp {
    async fn get(&self, url: &str) -> anyhow::Result<HttpResponse> {
        let resp = self.request(url)?.send().await?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value.to_str().ok().map(|v| (name.as_str().to_string(), v.to_string()))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let body = resp.bytes().await?.to_vec();
        Ok(HttpResponse { status, headers, body })
    }
}

/// Final startup pre-warm status and counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrewarmSummary {
    pub discovered_fmspcs: usize,
    pub attempted: usize,
    pub successes: usize,
    pub failures: usize,
}

#[derive(Clone, Debug)]
enum PrewarmOutcome {
    Ready(PrewarmSummary),
    Failed(String),
}

/// Cache key for PCCS collateral entries
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PccsInput {
    fmspc: String,
    ca: String,
}

impl PccsInput {
    /// Builds a cache key from FMSPC and CA identifier
    fn new(fmspc: String, ca: &'static str) -> Self {
        Self { fmspc, ca: ca.to_string() }
    }
}

/// Fetches collateral from PCCS for a given FMSPC and CA
async fn fetch_collateral(
    client: &SharedCollateralClient,
    fmspc: String,
    ca: &'static str,
) -> Result<QuoteCollateralV3, PccsError> {
    #[cfg(test)]
    install_test_crypto_provider();

    client.fetch_for_fmspc_without_pck_chain(&fmspc, ca, false).await.map_err(Into::into)
}

/// Extracts the earliest next update timestamp from collateral metadata
///
/// This returns the soonest timestamp from either:
/// - The TCB
/// - The Quoting enclave
/// - The root CA certificate revocation list
/// - The PCK certificate revocation list
fn extract_next_update(collateral: &QuoteCollateralV3, now: i64) -> Result<i64, PccsError> {
    let tcb_info: TcbInfo = serde_json::from_str(&collateral.tcb_info).map_err(|e| {
        PccsError::PccsCollateralParse(format!("Failed to parse TCB info JSON: {e}"))
    })?;
    let qe_identity: QeIdentityNextUpdate =
        serde_json::from_str(&collateral.qe_identity).map_err(|e| {
            PccsError::PccsCollateralParse(format!("Failed to parse QE identity JSON: {e}"))
        })?;

    let tcb_next_update = parse_next_update("tcb_info.nextUpdate", &tcb_info.next_update)?;
    let qe_next_update = parse_next_update("qe_identity.nextUpdate", &qe_identity.next_update)?;
    let root_ca_crl_next_update =
        parse_crl_next_update("root_ca_crl.nextUpdate", &collateral.root_ca_crl)?;
    let pck_crl_next_update = parse_crl_next_update("pck_crl.nextUpdate", &collateral.pck_crl)?;
    let next_update =
        tcb_next_update.min(qe_next_update).min(root_ca_crl_next_update).min(pck_crl_next_update);

    if now >= next_update {
        return Err(PccsError::PccsCollateralExpired(format!(
            "Collateral expired (tcb_next_update={}, qe_next_update={}, root_ca_crl_next_update={}, pck_crl_next_update={}, now={now})",
            tcb_info.next_update,
            qe_identity.next_update,
            root_ca_crl_next_update,
            pck_crl_next_update
        )));
    }

    Ok(next_update)
}

/// Parses an RFC3339 nextUpdate value into a unix timestamp
fn parse_next_update(field: &str, value: &str) -> Result<i64, PccsError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|e| {
            PccsError::PccsCollateralParse(format!("Failed to parse {field} as RFC3339: {e}"))
        })
        .map(|parsed| parsed.unix_timestamp())
}

/// Parse a certificate revocation list and extract the timestamp for next
/// update
fn parse_crl_next_update(field: &str, crl_der: &[u8]) -> Result<i64, PccsError> {
    let (_, crl) = CertificateRevocationList::from_der(crl_der).map_err(|e| {
        PccsError::PccsCollateralParse(format!("Failed to parse {field} as DER CRL: {e}"))
    })?;
    let next_update = crl
        .next_update()
        .ok_or_else(|| PccsError::PccsCollateralParse(format!("Missing {field} in DER CRL")))?;
    Ok(next_update.timestamp())
}

/// Returns current unix time in seconds
fn unix_now() -> Result<i64, PccsError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}

/// Computes how many seconds to sleep before refresh should start
fn refresh_sleep_seconds(next_update: i64, now: i64) -> u64 {
    let refresh_at = next_update - REFRESH_MARGIN_SECS;
    if refresh_at <= now { 0 } else { (refresh_at - now) as u64 }
}

/// Inserts or updates a cache entry while preserving any active refresh
/// task
fn upsert_cache_entry(
    cache: &mut HashMap<PccsInput, CacheEntry>,
    key: PccsInput,
    collateral: QuoteCollateralV3,
    next_update: i64,
) {
    match cache.get_mut(&key) {
        Some(existing) => {
            existing.collateral = collateral;
            existing.next_update = next_update;
        }
        None => {
            cache.insert(key, CacheEntry { collateral, next_update, refresh_task: None });
        }
    }
}

/// Converts CA identifier string into the expected static literal
fn ca_as_static(ca: &str) -> Option<&'static str> {
    match ca {
        "processor" => Some("processor"),
        "platform" => Some("platform"),
        _ => None,
    }
}

/// Background loop that refreshes collateral for a single cache key
async fn refresh_loop(
    weak_cache: Weak<RwLock<HashMap<PccsInput, CacheEntry>>>,
    collateral_client: SharedCollateralClient,
    key: PccsInput,
) {
    let Some(ca_static) = ca_as_static(&key.ca) else {
        tracing::warn!(ca = key.ca, "Unsupported collateral CA value, refresh loop stopping");
        return;
    };

    loop {
        let Some(cache) = weak_cache.upgrade() else {
            return;
        };
        let next_update = {
            let Ok(cache_guard) = cache.read() else {
                tracing::warn!("PCCS cache lock poisoned, refresh loop stopping");
                return;
            };
            let Some(entry) = cache_guard.get(&key) else {
                return;
            };
            entry.next_update
        };

        // Sleep until shortly before next update is due
        let now = match unix_now() {
            Ok(now) => now,
            Err(e) => {
                tracing::warn!(error = %e, "Failed to read system time for PCCS refresh");
                sleep(Duration::from_secs(REFRESH_RETRY_SECS)).await;
                continue;
            }
        };
        let sleep_secs = refresh_sleep_seconds(next_update, now);
        sleep(Duration::from_secs(sleep_secs)).await;

        // Re-check the entry after waking in case another task updated it
        let now = match unix_now() {
            Ok(now) => now,
            Err(e) => {
                tracing::warn!(error = %e, "Failed to read system time for PCCS refresh");
                sleep(Duration::from_secs(REFRESH_RETRY_SECS)).await;
                continue;
            }
        };
        let Some(cache) = weak_cache.upgrade() else {
            return;
        };
        let should_refresh = {
            let Ok(cache_guard) = cache.read() else {
                tracing::warn!("PCCS cache lock poisoned, refresh loop stopping");
                return;
            };
            let Some(entry) = cache_guard.get(&key) else {
                return;
            };
            refresh_sleep_seconds(entry.next_update, now) == 0
        };
        if !should_refresh {
            // The cached schedule moved forward, so skip the redundant
            // fetch.
            continue;
        }

        match fetch_collateral(&collateral_client, key.fmspc.clone(), ca_static).await {
            Ok(collateral) => {
                let validate_now = match unix_now() {
                    Ok(timestamp) => timestamp,
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "Failed to read system time for PCCS refresh validation"
                        );
                        sleep(Duration::from_secs(REFRESH_RETRY_SECS)).await;
                        continue;
                    }
                };
                match extract_next_update(&collateral, validate_now) {
                    Ok(new_next_update) => {
                        let Some(cache) = weak_cache.upgrade() else {
                            return;
                        };
                        let Ok(mut cache_guard) = cache.write() else {
                            tracing::warn!("PCCS cache lock poisoned, refresh loop stopping");
                            return;
                        };
                        let Some(entry) = cache_guard.get_mut(&key) else {
                            return;
                        };
                        entry.collateral = collateral;
                        entry.next_update = new_next_update;
                        tracing::debug!(
                            fmspc = key.fmspc,
                            ca = key.ca,
                            next_update = new_next_update,
                            "Refreshed PCCS collateral in background"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            fmspc = key.fmspc,
                            ca = key.ca,
                            error = %e,
                            "Fetched PCCS collateral but nextUpdate validation failed"
                        );
                        sleep(Duration::from_secs(REFRESH_RETRY_SECS)).await;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    fmspc = key.fmspc,
                    ca = key.ca,
                    error = %e,
                    "Background PCCS collateral refresh failed"
                );
                sleep(Duration::from_secs(REFRESH_RETRY_SECS)).await;
            }
        }
    }
}

/// Cached collateral entry with refresh metadata
struct CacheEntry {
    collateral: QuoteCollateralV3,
    next_update: i64,
    refresh_task: Option<JoinHandle<()>>,
}

/// Minimal QE identity shape needed to read nextUpdate
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct QeIdentityNextUpdate {
    next_update: String,
}

#[derive(Debug, serde::Deserialize)]
struct FmspcEntry {
    fmspc: String,
    #[allow(dead_code)]
    platform: String,
}

#[derive(Default)]
struct PrewarmStats {
    discovered_fmspcs: AtomicUsize,
    attempted: AtomicUsize,
    successes: AtomicUsize,
    failures: AtomicUsize,
    completed: AtomicBool,
}

impl PrewarmStats {
    fn snapshot(&self) -> PrewarmSummary {
        PrewarmSummary {
            discovered_fmspcs: self.discovered_fmspcs.load(Ordering::SeqCst),
            attempted: self.attempted.load(Ordering::SeqCst),
            successes: self.successes.load(Ordering::SeqCst),
            failures: self.failures.load(Ordering::SeqCst),
        }
    }
}

#[derive(Error, Debug)]
pub enum PccsError {
    #[error("DCAP quote verification: {0}")]
    DcapQvl(#[from] anyhow::Error),
    #[error("PCCS collateral parse error: {0}")]
    PccsCollateralParse(String),
    #[error("PCCS collateral expired: {0}")]
    PccsCollateralExpired(String),
    #[error("System Time: {0}")]
    SystemTime(#[from] std::time::SystemTimeError),
    #[error("HTTP client: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("Invalid Intel PCS subscription key: {0}")]
    InvalidSubscriptionKey(#[from] InvalidHeaderValue),
    #[error(
        "no process-level rustls crypto provider is installed; install one at application \
         startup, e.g. `rustls::crypto::aws_lc_rs::default_provider().install_default()` — \
         see https://github.com/rustls/rustls#cryptography-providers"
    )]
    MissingCryptoProvider,
    #[error("Failed to fetch FMSPC: {0}")]
    FmspcFetch(reqwest::StatusCode),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("PCCS prewarm failed: {0}")]
    PrewarmFailed(String),
    #[error("PCCS prewarm signal channel closed before completion")]
    PrewarmSignalClosed,
    #[error("PCCS prewarm is disabled for this instance")]
    PrewarmDisabled,
    #[error("Timestamp exceeds i64 range")]
    TimeStampExceedsI64,
    #[error("PCCS cache lock poisoned")]
    CachePoisoned,
    #[error("PCCS cache is disabled; synchronous collateral lookup is unavailable")]
    CacheDisabled,
    #[error("No collateral in cache for FMSPC {0}")]
    NoCollateralForFmspc(String),
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
    };

    use mock_tdx::{MockPcsConfig, MockPcsServer, mock_collateral, spawn_mock_pcs_server};
    use tokio::time::Duration;

    use super::*;

    fn mock_tdx_fmspc() -> String {
        let collateral = mock_collateral();
        let tcb_info: TcbInfo = serde_json::from_str(&collateral.tcb_info).unwrap();
        tcb_info.fmspc
    }

    fn assert_observed_subscription_keys(mock: &MockPcsServer, expected: Option<&str>) {
        let observed = mock.subscription_keys();
        assert!(!observed.is_empty(), "expected the mock PCS to receive requests");
        assert!(
            observed.iter().all(|key| key.as_deref() == expected),
            "observed keys: {observed:?}"
        );
    }

    #[test]
    fn intel_pcs_source_uses_canonical_url_and_redacts_key() {
        let source =
            CollateralSource::IntelPcs { subscription_key: Some("super-secret-key".to_string()) };
        let debug = format!("{source:?}");
        assert!(debug.contains("subscription_key_configured: true"));
        assert!(!debug.contains("super-secret-key"));

        let pccs = Pccs::new(source, CachePolicy::Passthrough);
        assert_eq!(pccs.url, PCS_URL);
        assert_eq!(pccs.http_client.subscription_key.as_deref(), Some("super-secret-key"));
    }

    #[test]
    fn subscription_key_is_scoped_to_the_configured_origin() {
        let pccs = Pccs::new(
            CollateralSource::IntelPcs { subscription_key: Some("origin-key".to_string()) },
            CachePolicy::Passthrough,
        );

        let pcs_request = pccs
            .http_client
            .request(&format!("{PCS_URL}/tdx/certification/v4/tcb"))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(pcs_request.headers().get(PCS_SUBSCRIPTION_KEY_HEADER).unwrap(), "origin-key");

        for url in [
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
            "https://api.trustedservices.intel.com.attacker.example/",
            "http://api.trustedservices.intel.com/",
            "https://api.trustedservices.intel.com:444/",
        ] {
            let request = pccs.http_client.request(url).unwrap().build().unwrap();
            assert!(
                request.headers().get(PCS_SUBSCRIPTION_KEY_HEADER).is_none(),
                "subscription key attached to off-origin URL: {url}"
            );
        }
    }

    #[tokio::test]
    async fn hybrid_tls_rejects_plain_http() {
        let pccs = Pccs::new_with_hybrid_tls(
            CollateralSource::Pccs { url: "http://127.0.0.1:1".to_string() },
            CachePolicy::Passthrough,
        );
        let Err(PccsError::Reqwest(error)) = pccs.fetch_fmspcs().await else {
            panic!("expected an HTTPS-only request error");
        };
        assert!(error.is_builder(), "{error:?}");
    }

    #[tokio::test]
    async fn both_collateral_clients_require_hybrid_tls() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let tls = hybrid_tls_builder().with_root_certificates(roots).with_no_client_auth();

        for subscription_key in [None, Some("hybrid-key")] {
            for server_group in [aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519] {
                let supports_hybrid = server_group.name() == rustls::NamedGroup::X25519MLKEM768;
                let mut provider = aws_lc_rs::default_provider();
                provider.kx_groups = vec![server_group];
                let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![cert.der().clone()],
                        signing_key.serialize_der().try_into().unwrap(),
                    )
                    .unwrap();
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let base_url =
                    format!("https://localhost:{}", listener.local_addr().unwrap().port());
                let server = thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut tls = rustls::ServerConnection::new(Arc::new(server_tls)).unwrap();
                    if !supports_hybrid {
                        assert!(tls.complete_io(&mut socket).is_err());
                        return;
                    }
                    tls.complete_io(&mut socket).unwrap();
                    assert_eq!(
                        tls.negotiated_key_exchange_group().unwrap().name(),
                        rustls::NamedGroup::X25519MLKEM768
                    );
                    let mut stream = rustls::Stream::new(&mut tls, &mut socket);
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).unwrap();
                    let request = String::from_utf8_lossy(&request[..read]).to_ascii_lowercase();
                    assert_eq!(
                        request.contains("ocp-apim-subscription-key: hybrid-key"),
                        subscription_key.is_some()
                    );
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    stream.flush().unwrap();
                });
                let http = SharedReqwestHttp::new(
                    &base_url,
                    subscription_key.map(str::to_string),
                    Some(tls.clone()),
                );
                let result = http.get(&base_url).await;
                assert_eq!(
                    result.map(|response| response.status).ok(),
                    supports_hybrid.then_some(200)
                );
                server.join().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn authenticated_client_does_not_follow_cross_origin_redirects() {
        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_task = thread::spawn(move || {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let mut request = [0; 4096];
            let bytes_read = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..bytes_read]).to_ascii_lowercase();
            assert!(request.contains("ocp-apim-subscription-key: redirect-key"));
            stream
                .write_all(
                    b"HTTP/1.1 307 Temporary Redirect\r\n\
                      Location: http://127.0.0.1:1/\r\n\
                      Content-Length: 0\r\n\
                      Connection: close\r\n\r\n",
                )
                .unwrap();
        });

        let base_url = format!("http://{redirect_addr}");
        let client = SharedReqwestHttp::new(&base_url, Some("redirect-key".to_string()), None);
        let response = client.request(&base_url).unwrap().send().await.unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        redirect_task.join().unwrap();
    }

    #[tokio::test]
    async fn authenticated_client_limits_same_origin_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop_server = stop.clone();
        let requests_server = requests.clone();
        let server = thread::spawn(move || {
            while !stop_server.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                };
                requests_server.fetch_add(1, Ordering::SeqCst);
                let mut request = [0; 4096];
                stream.read(&mut request).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 307 Temporary Redirect\r\n\
                          Location: /\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .unwrap();
            }
        });

        let base_url = format!("http://{addr}");
        let client = SharedReqwestHttp::new(&base_url, Some("redirect-key".to_string()), None);
        let result =
            tokio::time::timeout(Duration::from_secs(2), client.request(&base_url).unwrap().send())
                .await;
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();

        let error = result.expect("redirect loop should terminate promptly").unwrap_err();
        assert!(error.is_redirect());
        assert_eq!(requests.load(Ordering::SeqCst), 11);
    }

    #[test]
    fn pccs_source_never_configures_an_intel_subscription_key() {
        let pccs = Pccs::new(
            CollateralSource::Pccs { url: "https://pccs.example/".to_string() },
            CachePolicy::Passthrough,
        );
        assert_eq!(pccs.url, "https://pccs.example");
        assert!(pccs.http_client.subscription_key.is_none());
    }

    #[tokio::test]
    async fn malformed_subscription_key_is_rejected_without_panicking_or_leaking() {
        let pccs = Pccs::new(
            CollateralSource::IntelPcs { subscription_key: Some("invalid\nkey".to_string()) },
            CachePolicy::Passthrough,
        );
        let error =
            pccs.get_collateral("000000000000".to_string(), "processor", 0).await.unwrap_err();
        assert!(!error.to_string().contains("invalid\nkey"));
    }

    #[tokio::test]
    async fn test_mock_pcs_server_helper_with_get_collateral() {
        let fmspc = mock_tdx_fmspc();
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();

        let pccs =
            Pccs::new(CollateralSource::Pccs { url: mock.base_url.clone() }, CachePolicy::OnDemand);
        let now = 1_700_000_000_u64;
        let (_, is_fresh) = pccs.get_collateral(fmspc, "processor", now).await.unwrap();
        assert!(is_fresh);
        assert_observed_subscription_keys(&mock, None);
    }

    #[tokio::test]
    async fn test_passthrough_policy_fetches_collateral_every_time() {
        let fmspc = mock_tdx_fmspc();
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();
        let pccs = Pccs::new(
            CollateralSource::Pccs { url: mock.base_url.clone() },
            CachePolicy::Passthrough,
        );

        let (_, first_is_fresh) =
            pccs.get_collateral(fmspc.clone(), "processor", 1_700_000_000).await.unwrap();
        let (_, second_is_fresh) =
            pccs.get_collateral(fmspc.clone(), "processor", 1_700_000_000).await.unwrap();

        assert!(pccs.inner.is_none());
        assert!(first_is_fresh);
        assert!(second_is_fresh);
        assert_eq!(mock.tcb_call_count(), 2);
        assert_eq!(mock.qe_call_count(), 2);
        assert!(matches!(
            pccs.get_collateral_sync(fmspc, "processor", 1_700_000_000),
            Err(PccsError::CacheDisabled)
        ));
    }

    #[tokio::test]
    async fn test_passthrough_policy_rejects_expired_crl() {
        let collateral = mock_collateral();
        let crl_expiry = parse_crl_next_update("root_ca_crl.nextUpdate", &collateral.root_ca_crl)
            .unwrap()
            .min(parse_crl_next_update("pck_crl.nextUpdate", &collateral.pck_crl).unwrap());
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();
        let pccs = Pccs::new(
            CollateralSource::Pccs { url: mock.base_url.clone() },
            CachePolicy::Passthrough,
        );

        let error = pccs
            .get_collateral(mock_tdx_fmspc(), "processor", u64::try_from(crl_expiry).unwrap())
            .await
            .unwrap_err();

        assert!(matches!(error, PccsError::PccsCollateralExpired(_)));
    }

    #[test]
    fn test_extract_next_update_includes_crl_expiry() {
        let mut collateral: QuoteCollateralV3 = mock_collateral();

        let mut tcb_info: serde_json::Value = serde_json::from_str(&collateral.tcb_info).unwrap();
        tcb_info["nextUpdate"] = serde_json::Value::String("2999-01-01T00:00:00Z".to_string());
        collateral.tcb_info = serde_json::to_string(&tcb_info).unwrap();

        let mut qe_identity: serde_json::Value =
            serde_json::from_str(&collateral.qe_identity).unwrap();
        qe_identity["nextUpdate"] = serde_json::Value::String("2999-01-01T00:00:00Z".to_string());
        collateral.qe_identity = serde_json::to_string(&qe_identity).unwrap();

        let expected = parse_crl_next_update("root_ca_crl.nextUpdate", &collateral.root_ca_crl)
            .unwrap()
            .min(parse_crl_next_update("pck_crl.nextUpdate", &collateral.pck_crl).unwrap());

        assert_eq!(extract_next_update(&collateral, 0).unwrap(), expected);
    }

    #[tokio::test]
    async fn test_authenticated_proactive_refresh_updates_cached_entry() {
        let initial_now = unix_now().unwrap();
        let initial_next_update =
            OffsetDateTime::from_unix_timestamp(initial_now + 2).unwrap().format(&Rfc3339).unwrap();
        let refreshed_next_update = OffsetDateTime::from_unix_timestamp(initial_now + 3600)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        let fmspc = mock_tdx_fmspc();

        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: initial_next_update.clone(),
            qe_next_update: initial_next_update,
            refreshed_tcb_next_update: Some(refreshed_next_update.clone()),
            refreshed_qe_next_update: Some(refreshed_next_update),
        })
        .await
        .unwrap();

        let pccs = Pccs::new_with_endpoint(
            mock.base_url.clone(),
            Some("refresh-key".to_string()),
            CachePolicy::OnDemand,
            None,
        );
        let (_, is_fresh) =
            pccs.get_collateral(fmspc.clone(), "processor", initial_now as u64).await.unwrap();
        assert!(is_fresh);
        assert_eq!(mock.tcb_call_count(), 1);
        assert_eq!(mock.qe_call_count(), 1);

        let (_, is_fresh_second) =
            pccs.get_collateral(fmspc.clone(), "processor", initial_now as u64).await.unwrap();
        assert!(!is_fresh_second);
        assert_eq!(mock.tcb_call_count(), 1);
        assert_eq!(mock.qe_call_count(), 1);

        for _ in 0..60 {
            if mock.tcb_call_count() >= 2 && mock.qe_call_count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        assert!(mock.tcb_call_count() >= 2, "expected proactive TCB refresh to run");
        assert!(mock.qe_call_count() >= 2, "expected proactive QE identity refresh to run");

        let before_check_calls = mock.tcb_call_count();
        let now_after_background = unix_now().unwrap();
        let (_, is_fresh_again) =
            pccs.get_collateral(fmspc, "processor", now_after_background as u64).await.unwrap();
        assert!(!is_fresh_again);
        assert_eq!(mock.tcb_call_count(), before_check_calls);
        assert_observed_subscription_keys(&mock, Some("refresh-key"));
    }

    #[tokio::test]
    async fn test_authenticated_ready_waits_for_startup_prewarm() {
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: true,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();
        let pccs = Pccs::new_with_endpoint(
            mock.base_url.clone(),
            Some("prewarm-key".to_string()),
            CachePolicy::Prewarmed,
            None,
        );
        let summary =
            tokio::time::timeout(Duration::from_secs(5), pccs.ready()).await.unwrap().unwrap();
        assert_eq!(summary.discovered_fmspcs, 1);
        assert_eq!(summary.attempted, 2);
        assert_eq!(summary.successes, 2);
        assert_eq!(summary.failures, 0);
        assert_observed_subscription_keys(&mock, Some("prewarm-key"));

        let (total_entries, fmspc, ca) = {
            let cache_guard = pccs.inner.as_ref().unwrap().cache.read().unwrap();
            let total_entries = cache_guard.len();
            let (fmspc, ca) = cache_guard
                .keys()
                .next()
                .map(|k| (k.fmspc.clone(), k.ca.clone()))
                .expect("expected startup pre-provision to populate PCCS cache");
            (total_entries, fmspc, ca)
        };
        assert_eq!(total_entries, 2, "expected startup pre-provision to cache processor+platform");
        let ca_static = ca_as_static(&ca).expect("unexpected CA value in warmed cache entry");
        let now = unix_now().unwrap();
        let (_, is_fresh) = pccs.get_collateral(fmspc, ca_static, now as u64).await.unwrap();
        assert!(!is_fresh);
    }

    #[tokio::test]
    async fn test_ready_supports_multiple_waiters() {
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: true,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();
        let pccs = Pccs::new(
            CollateralSource::Pccs { url: mock.base_url.clone() },
            CachePolicy::Prewarmed,
        );
        let pccs_clone = pccs.clone();

        let (first, second) = tokio::join!(pccs.ready(), pccs_clone.ready());
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first, second);
        assert_eq!(first.discovered_fmspcs, 1);
    }

    #[tokio::test]
    async fn test_ready_returns_error_when_prewarm_bootstrap_fails() {
        let pccs = Pccs::new(
            CollateralSource::Pccs { url: "http://127.0.0.1:1".to_string() },
            CachePolicy::Prewarmed,
        );
        let ready_result =
            tokio::time::timeout(Duration::from_secs(2), pccs.ready()).await.unwrap();
        assert!(matches!(ready_result, Err(PccsError::PrewarmFailed(_))));
    }

    #[tokio::test]
    async fn test_ready_returns_error_when_prewarm_disabled() {
        let pccs =
            Pccs::new(CollateralSource::IntelPcs { subscription_key: None }, CachePolicy::OnDemand);
        let ready_result = pccs.ready().await;
        assert!(matches!(ready_result, Err(PccsError::PrewarmDisabled)));
    }

    #[tokio::test]
    async fn test_get_collateral_sync_repairs_cache_miss_in_background() {
        let fmspc = mock_tdx_fmspc();
        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: "2999-01-01T00:00:00Z".to_string(),
            qe_next_update: "2999-01-01T00:00:00Z".to_string(),
            refreshed_tcb_next_update: None,
            refreshed_qe_next_update: None,
        })
        .await
        .unwrap();

        let pccs =
            Pccs::new(CollateralSource::Pccs { url: mock.base_url.clone() }, CachePolicy::OnDemand);
        let now = unix_now().unwrap() as u64;

        let err = pccs.get_collateral_sync(fmspc.clone(), "processor", now);
        assert!(matches!(err, Err(PccsError::NoCollateralForFmspc(_))));

        for _ in 0..50 {
            if pccs.get_collateral_sync(fmspc.clone(), "processor", now).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let collateral = pccs.get_collateral_sync(fmspc, "processor", now);
        assert!(collateral.is_ok(), "expected sync miss repair to populate cache");
        assert_eq!(mock.tcb_call_count(), 1);
        assert_eq!(mock.qe_call_count(), 1);
    }

    #[tokio::test]
    async fn test_get_collateral_sync_repairs_expired_cache_entry_in_background() {
        let initial_now = unix_now().unwrap();
        let initial_next_update =
            OffsetDateTime::from_unix_timestamp(initial_now + 1).unwrap().format(&Rfc3339).unwrap();
        let refreshed_next_update = OffsetDateTime::from_unix_timestamp(initial_now + 3600)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        let fmspc = mock_tdx_fmspc();

        let mock = spawn_mock_pcs_server(MockPcsConfig {
            include_fmspcs_listing: false,
            tcb_next_update: initial_next_update.clone(),
            qe_next_update: initial_next_update,
            refreshed_tcb_next_update: Some(refreshed_next_update.clone()),
            refreshed_qe_next_update: Some(refreshed_next_update),
        })
        .await
        .unwrap();

        let pccs =
            Pccs::new(CollateralSource::Pccs { url: mock.base_url.clone() }, CachePolicy::OnDemand);
        let (_, is_fresh) =
            pccs.get_collateral(fmspc.clone(), "processor", initial_now as u64).await.unwrap();
        assert!(is_fresh);

        {
            let mut cache = pccs.inner.as_ref().unwrap().cache.write().unwrap();
            let entry = cache
                .get_mut(&PccsInput::new(fmspc.clone(), "processor"))
                .expect("expected cached collateral entry");
            entry.next_update = initial_now - 1;
            entry.refresh_task = None;
        }

        let stale_collateral = pccs.get_collateral_sync(fmspc, "processor", initial_now as u64);
        assert!(stale_collateral.is_ok(), "expected stale collateral to be returned");

        for _ in 0..50 {
            if mock.tcb_call_count() >= 2 && mock.qe_call_count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(mock.tcb_call_count() >= 2, "expected background refresh after sync expired hit");
        assert!(mock.qe_call_count() >= 2, "expected background refresh after sync expired hit");
    }
}
