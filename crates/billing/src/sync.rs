//! The worker's side: makes plans follow what Stripe says.

use std::time::Duration;

use feed_common::config::{ConfigError, Env};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::{sync::watch, time::sleep};
use uuid::Uuid;

use crate::{
    Products,
    stripe::{Stripe, StripeError, Subscription},
};

const IDLE: Duration = Duration::from_secs(2);
const LEASE: &str = "1 minute";

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error(transparent)]
    Stripe(#[from] StripeError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

pub struct Sync {
    pool: PgPool,
    stripe: Stripe,
    products: Products,
}

/// What a customer has.
#[derive(Debug, PartialEq, Eq)]
struct State {
    plan: &'static str,
    subscription: String,
    unpaid: bool,
    renews_at: Option<OffsetDateTime>,
    ends_at: Option<OffsetDateTime>,
}

impl Sync {
    /// `None` if there is no key.
    ///
    /// # Errors
    /// If there is a key, but another setting is missing or malformed.
    pub fn from_env(env: &Env, pool: PgPool) -> Result<Option<Self>, ConfigError> {
        let Some(key) = env.optional_secret("FEED_STRIPE_KEY")? else {
            return Ok(None);
        };
        Ok(Some(Self {
            pool,
            stripe: Stripe::from_env(env, key)?,
            products: Products::from_env(env)?,
        }))
    }

    /// Works until told to stop.
    pub async fn run(self, mut stopping: watch::Receiver<bool>) {
        while !*stopping.borrow() {
            match self.run_once().await {
                Ok(true) => continue,
                Ok(false) => {}
                // It is due again when the lease ends.
                Err(error) => tracing::error!(%error, "a subscription could not be checked"),
            }
            tokio::select! {
                () = sleep(IDLE) => {}
                _ = stopping.changed() => {}
            }
        }
    }

    /// Checks one customer. Returns whether any was due.
    ///
    /// # Errors
    /// If Stripe or the database is unavailable. Nothing changes then.
    pub async fn run_once(&self) -> Result<bool, SyncError> {
        let lease = Uuid::new_v4();
        let due: Option<(Uuid, String)> =
            sqlx::query_as("SELECT tenant, customer FROM app.claim_billing(1, $1, $2::interval)")
                .bind(lease)
                .bind(LEASE)
                .fetch_optional(&self.pool)
                .await?;
        let Some((tenant, customer)) = due else {
            return Ok(false);
        };
        let deleted = self.stripe.customer(&customer).await?.deleted;
        let state = if deleted {
            None
        } else {
            let subscriptions = self.stripe.subscriptions(&customer).await?;
            self.products.state(tenant, &subscriptions)
        };
        let applied: bool =
            sqlx::query_scalar("SELECT app.apply_billing($1, $2, $3, $4, $5, $6, $7, $8)")
                .bind(tenant)
                .bind(lease)
                .bind(state.as_ref().map(|state| state.plan))
                .bind(state.as_ref().map(|state| &state.subscription))
                .bind(state.as_ref().is_some_and(|state| state.unpaid))
                .bind(state.as_ref().and_then(|state| state.renews_at))
                .bind(state.as_ref().and_then(|state| state.ends_at))
                .bind(deleted)
                .fetch_one(&self.pool)
                .await?;
        if applied {
            let plan = state.as_ref().map(|state| state.plan);
            let unpaid = state.is_some_and(|state| state.unpaid);
            tracing::info!(target: "audit", %tenant, plan, unpaid, "subscription checked");
        }
        Ok(true)
    }
}

impl Products {
    fn state(&self, tenant: Uuid, subscriptions: &[Subscription]) -> Option<State> {
        let mut found: Vec<State> = Vec::new();
        for (plan, product) in self.all() {
            for subscription in subscriptions {
                // `incomplete` was never paid, `paused` is a trial that ended
                // without a card.
                let unpaid = match subscription.status.as_str() {
                    "active" | "trialing" => false,
                    "past_due" | "unpaid" => true,
                    _ => continue,
                };
                let item = subscription
                    .items
                    .data
                    .iter()
                    .find(|item| item.price.product == product);
                let Some(item) = item else { continue };
                let period_end = OffsetDateTime::from_unix_timestamp(item.current_period_end).ok();
                let ends_at = subscription
                    .cancel_at
                    .and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok())
                    .or(period_end.filter(|_| subscription.cancel_at_period_end));
                found.push(State {
                    plan,
                    subscription: subscription.id.clone(),
                    unpaid,
                    renews_at: period_end.filter(|_| ends_at.is_none()),
                    ends_at,
                });
            }
        }
        if found.len() > 1 {
            tracing::error!(%tenant, "somebody pays for more than one subscription");
        }
        // The best that is paid for; of what is not, the best.
        found.sort_by_key(|state| (!state.unpaid, state.plan == "team"));
        found.pop()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn subscription(id: &str, status: &str, product: &str) -> serde_json::Value {
        json!({
            "id": id, "status": status, "cancel_at": null, "cancel_at_period_end": false,
            "items": { "data": [{ "current_period_end": 1_800_000_000, "price": {
                "id": "price_1", "product": product, "currency": "eur", "unit_amount": 900,
                "recurring": null, "tax_behavior": null } }] },
        })
    }

    fn state(subscriptions: Vec<serde_json::Value>) -> Option<State> {
        let products = Products {
            pro: "prod_pro".to_owned(),
            team: "prod_team".to_owned(),
        };
        let subscriptions: Vec<Subscription> =
            serde_json::from_value(subscriptions.into()).unwrap();
        products.state(Uuid::nil(), &subscriptions)
    }

    #[test]
    fn only_what_is_or_was_paid_for_gives_a_plan() {
        for (status, expected) in [
            ("active", Some(false)),
            ("trialing", Some(false)),
            ("past_due", Some(true)),
            ("unpaid", Some(true)),
            ("incomplete", None),
            ("incomplete_expired", None),
            ("paused", None),
            ("canceled", None),
            ("something new", None),
        ] {
            let found = state(vec![subscription("sub_1", status, "prod_pro")]);
            assert_eq!(found.map(|state| state.unpaid), expected, "{status}");
        }
        assert_eq!(state(vec![]), None);
        let foreign = subscription("sub_1", "active", "prod_mug");
        assert_eq!(state(vec![foreign]), None);
    }

    #[test]
    fn the_best_paid_subscription_wins() {
        let pick = |all: &[(&str, &str, &str)]| {
            let all = all
                .iter()
                .map(|(id, status, product)| subscription(id, status, product));
            state(all.collect()).unwrap().subscription
        };
        let (pro, team) = (("p", "active", "prod_pro"), ("t", "active", "prod_team"));
        assert_eq!(pick(&[pro, team]), "t");
        assert_eq!(pick(&[team, pro]), "t");
        assert_eq!(pick(&[pro, ("t", "past_due", "prod_team")]), "p");
    }

    #[test]
    fn a_cancelled_subscription_lasts_until_the_end_of_the_period() {
        let end = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let mut one = subscription("sub_1", "active", "prod_pro");
        let running = state(vec![one.clone()]).unwrap();
        assert_eq!((running.renews_at, running.ends_at), (Some(end), None));
        one["cancel_at_period_end"] = json!(true);
        let ending = state(vec![one.clone()]).unwrap();
        assert_eq!((ending.renews_at, ending.ends_at), (None, Some(end)));
        one["cancel_at"] = json!(1_700_000_000);
        let ending = state(vec![one]).unwrap().ends_at.unwrap();
        assert_eq!(ending.unix_timestamp(), 1_700_000_000);
    }
}
