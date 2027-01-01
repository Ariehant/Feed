//! The web process's side: what is on offer, and the ways to Stripe and back.

use std::time::{Duration, Instant};

use feed_common::config::{ConfigError, Env};
use feed_db::TenantTx;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use crate::{
    Products, event,
    stripe::{Page, Price, Stripe, StripeError, Subscription},
};

/// Prices rarely change, and everybody who looks at the pricing page asks.
const OFFERS_KEPT: Duration = Duration::from_mins(5);
/// If they cannot be had, the next visitor should not have to wait as well.
const FAILURE_KEPT: Duration = Duration::from_secs(20);

#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    #[error("no such price is on offer")]
    Price,
    #[error("there is a subscription already")]
    Subscribed,
    #[error("there never was a subscription")]
    NoCustomer,
    #[error("prices are not available")]
    NoPrices,
    #[error(transparent)]
    Stripe(#[from] StripeError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// A price that can be ordered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub price: String,
    pub plan: &'static str,
    /// In the currency's smallest unit.
    pub amount: i64,
    pub currency: String,
    /// `month` or `year`.
    pub interval: String,
    pub interval_count: i64,
    /// Whether tax is added on top.
    pub plus_tax: bool,
}

impl Offer {
    fn new(plan: &'static str, price: Price) -> Option<Self> {
        let recurring = price.recurring?;
        // Billing by use, or by the day, is not something the plans have.
        if recurring.usage_type != "licensed"
            || !matches!(recurring.interval.as_str(), "month" | "year")
        {
            return None;
        }
        Some(Self {
            price: price.id,
            plan,
            amount: price.unit_amount?,
            currency: price.currency,
            interval: recurring.interval,
            interval_count: recurring.interval_count,
            plus_tax: price.tax_behavior.as_deref() == Some("exclusive"),
        })
    }
}

#[derive(Default)]
struct Offers {
    list: Option<Vec<Offer>>,
    renew_at: Option<Instant>,
}

pub struct Shop {
    stripe: Stripe,
    products: Products,
    /// Missing where no messages arrive.
    webhook_secret: Option<SecretString>,
    /// Where people come back to.
    page: Url,
    with_tax: bool,
    offers: Mutex<Offers>,
}

impl Shop {
    /// `None` if there is no key: then plans cannot be ordered.
    ///
    /// # Errors
    /// If there is a key, but another setting is missing or malformed.
    pub fn from_env(env: &Env, public_url: &Url) -> Result<Option<Self>, ConfigError> {
        let Some(mut shop) = Self::without_messages(env, public_url)? else {
            return Ok(None);
        };
        shop.webhook_secret = Some(env.secret("FEED_STRIPE_WEBHOOK_SECRET")?);
        Ok(Some(shop))
    }

    /// For a process that gets no messages from Stripe, and so needs no secret to
    /// check them with.
    ///
    /// # Errors
    /// As [`from_env`](Self::from_env).
    pub fn without_messages(env: &Env, public_url: &Url) -> Result<Option<Self>, ConfigError> {
        let Some(key) = env.optional_secret("FEED_STRIPE_KEY")? else {
            return Ok(None);
        };
        let mut page = public_url.clone();
        page.set_path("/app/billing");
        Ok(Some(Self {
            stripe: Stripe::from_env(env, key)?,
            products: Products::from_env(env)?,
            webhook_secret: None,
            page,
            with_tax: env.optional("FEED_STRIPE_TAX")?.unwrap_or(false),
            offers: Mutex::default(),
        }))
    }

    /// What can be ordered, cheapest plan first.
    ///
    /// # Errors
    /// [`BillingError::NoPrices`] if Stripe does not answer and never did.
    pub async fn offers(&self) -> Result<Vec<Offer>, BillingError> {
        // Held while asking, so that only one request does.
        let mut offers = self.offers.lock().await;
        if offers.renew_at.is_none_or(|at| at <= Instant::now()) {
            let kept = match self.fetch_offers().await {
                Ok(list) => {
                    offers.list = Some(list);
                    OFFERS_KEPT
                }
                Err(error) => {
                    tracing::error!(%error, "cannot read the prices");
                    FAILURE_KEPT
                }
            };
            offers.renew_at = Some(Instant::now() + kept);
        }
        offers.list.clone().ok_or(BillingError::NoPrices)
    }

    async fn fetch_offers(&self) -> Result<Vec<Offer>, StripeError> {
        let [(pro, pro_product), (team, team_product)] = self.products.all();
        let (for_pro, for_team) = tokio::try_join!(
            self.stripe.prices(pro_product),
            self.stripe.prices(team_product)
        )?;
        let mut list = Vec::new();
        for (plan, prices) in [(pro, for_pro), (team, for_team)] {
            let mut offers: Vec<Offer> = prices
                .into_iter()
                .filter_map(|price| Offer::new(plan, price))
                .collect();
            offers.sort_by(|a, b| (&a.interval, a.amount).cmp(&(&b.interval, b.amount)));
            list.extend(offers);
        }
        Ok(list)
    }

    /// Prepares an order and returns the page of Stripe's to complete it on.
    ///
    /// # Errors
    /// If the price is not on offer, or the tenant has a subscription: that is
    /// changed in the [portal](Self::portal).
    pub async fn checkout(
        &self,
        pool: &PgPool,
        tenant: Uuid,
        email: &str,
        price: &str,
    ) -> Result<String, BillingError> {
        if !self
            .offers()
            .await?
            .iter()
            .any(|offer| offer.price == price)
        {
            return Err(BillingError::Price);
        }
        let reference = tenant.to_string();
        // No database connection is held while waiting for Stripe.
        let customer = if let Some(known) = customer(pool, tenant).await? {
            known
        } else {
            let new = self.stripe.create_customer(email, &reference).await?;
            let mut tx = TenantTx::begin(pool, tenant).await?;
            // Another request may have been faster. Its customer is used then,
            // and this one stays without a subscription.
            let known = sqlx::query_scalar("SELECT app.link_customer($1)")
                .bind(new.id)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            known
        };
        // In this order: what was ordered on a page before it closed is seen.
        self.stripe.close_checkouts(&customer).await?;
        let subscriptions = self.stripe.subscriptions(&customer).await?;
        let running = |found: &Subscription| !found.status.starts_with("incomplete");
        if subscriptions.iter().any(running) {
            request_sync(pool, &customer).await?;
            return Err(BillingError::Subscribed);
        }
        let mut success = self.page.clone();
        success.set_query(Some("ordered"));
        let page = self
            .stripe
            .open_checkout(
                &customer,
                &reference,
                price,
                success.as_str(),
                self.page.as_str(),
                self.with_tax,
            )
            .await?;
        address(page)
    }

    /// The page of Stripe's to pay, change the plan or cancel.
    ///
    /// # Errors
    /// [`BillingError::NoCustomer`] if the tenant never ordered anything.
    pub async fn portal(&self, pool: &PgPool, tenant: Uuid) -> Result<String, BillingError> {
        let customer = customer(pool, tenant)
            .await?
            .ok_or(BillingError::NoCustomer)?;
        let mut back = self.page.clone();
        back.set_query(Some("changed"));
        address(self.stripe.open_portal(&customer, back.as_str()).await?)
    }

    /// Deletes a customer with everything they subscribed to, without a refund.
    /// Does nothing if that happened before.
    ///
    /// # Errors
    /// If Stripe cannot be reached, or refuses.
    pub async fn forget(&self, customer: &str) -> Result<(), BillingError> {
        let known = match self.stripe.customer(customer).await {
            Ok(found) => !found.deleted,
            Err(StripeError::Refused {
                status: reqwest::StatusCode::NOT_FOUND,
                ..
            }) => false,
            Err(error) => return Err(error.into()),
        };
        if known {
            // So that nothing is ordered on a page that is still open.
            self.stripe.close_checkouts(customer).await?;
            self.stripe.delete_customer(customer).await?;
        }
        Ok(())
    }

    /// Takes a message from Stripe. Returns whether it was one.
    ///
    /// # Errors
    /// If the database is unavailable. Stripe then sends it again.
    pub async fn accept(
        &self,
        pool: &PgPool,
        signature: &str,
        body: &[u8],
    ) -> Result<bool, BillingError> {
        let Some(secret) = &self.webhook_secret else {
            return Ok(false);
        };
        let secret = secret.expose_secret().as_bytes();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if !event::is_signed(secret, signature, body, now) {
            return Ok(false);
        }
        if let Some(customer) = event::customer(body) {
            request_sync(pool, &customer).await?;
        }
        Ok(true)
    }
}

fn address(page: Page) -> Result<String, BillingError> {
    page.url.ok_or_else(|| {
        BillingError::Stripe(StripeError::Refused {
            status: reqwest::StatusCode::OK,
            code: "no_url".to_owned(),
            message: format!("{} has no address", page.id),
        })
    })
}

async fn customer(pool: &PgPool, tenant: Uuid) -> Result<Option<String>, sqlx::Error> {
    let mut tx = TenantTx::begin(pool, tenant).await?;
    sqlx::query_scalar("SELECT stripe_customer_id FROM app.tenants")
        .fetch_one(&mut *tx)
        .await
}

async fn request_sync(pool: &PgPool, customer: &str) -> Result<(), sqlx::Error> {
    let known: bool = sqlx::query_scalar("SELECT app.request_billing_sync($1)")
        .bind(customer)
        .fetch_one(pool)
        .await?;
    if !known {
        // The account may have customers from elsewhere.
        tracing::info!("a message from Stripe is about somebody unknown");
    }
    Ok(())
}
