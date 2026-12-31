//! Paid plans, sold through Stripe.
//!
//! Stripe knows who pays for what; `app.tenants.plan` only follows. The web
//! process ([`Shop`]) sends people to Stripe's own pages to order, pay and
//! cancel, so no card number ever comes here. When something changes, Stripe
//! calls a webhook, and the worker ([`Sync`]) asks for the current state. Only
//! the worker can change a plan.

mod event;
mod shop;
mod stripe;
mod sync;

use feed_common::config::{ConfigError, Env};

pub use shop::{BillingError, Offer, Shop};
pub use stripe::StripeError;
pub use sync::Sync;

/// The products that stand for the plans. Whoever subscribes to any price of one
/// has the plan, so prices can change without touching anybody's subscription.
#[derive(Clone, Debug)]
struct Products {
    pro: String,
    team: String,
}

impl Products {
    fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let products = Self {
            pro: env.required("FEED_STRIPE_PRODUCT_PRO")?,
            team: env.required("FEED_STRIPE_PRODUCT_TEAM")?,
        };
        if products.pro == products.team {
            return Err(ConfigError::Invalid {
                key: "FEED_STRIPE_PRODUCT_TEAM".to_owned(),
                reason: "it is the same product as for Pro".to_owned(),
            });
        }
        Ok(products)
    }

    /// The smaller plan first.
    fn all(&self) -> [(&'static str, &str); 2] {
        [("pro", &self.pro), ("team", &self.team)]
    }
}
