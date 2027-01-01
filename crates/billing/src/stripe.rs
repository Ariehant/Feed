//! The few calls to Stripe's API that are needed. The test below checks them
//! against Stripe's own description of it.

use std::{collections::HashMap, time::Duration};

use feed_common::config::{ConfigError, Env};
use reqwest::{Client, Method, RequestBuilder, StatusCode, redirect::Policy};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, de::DeserializeOwned};
use url::Url;

/// Answers keep this form, whatever Stripe changes later.
const VERSION: &str = "2026-12-16.endive";
const API: &str = "https://api.stripe.com";
/// Less than a request to the web process may take.
const TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug, thiserror::Error)]
pub enum StripeError {
    #[error("Stripe could not be reached: {0}")]
    Unreachable(#[from] reqwest::Error),
    /// The message is for developers. It names a missing permission of the key.
    #[error("Stripe refused ({status}, {code}): {message}")]
    Refused {
        status: StatusCode,
        code: String,
        message: String,
    },
}

#[derive(Deserialize)]
struct Failure {
    error: Problem,
}

#[derive(Default, Deserialize)]
struct Problem {
    code: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
pub struct List<T> {
    pub data: Vec<T>,
}

#[derive(Deserialize)]
pub struct Customer {
    pub id: String,
    /// Such a customer can still be looked up, but nothing else.
    #[serde(default)]
    pub deleted: bool,
}

/// A page of Stripe's to send somebody to. `url` is missing once it is closed.
#[derive(Deserialize)]
pub struct Page {
    pub id: String,
    pub url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Price {
    pub id: String,
    pub product: String,
    pub currency: String,
    /// In the currency's smallest unit. Missing for complicated prices.
    pub unit_amount: Option<i64>,
    pub recurring: Option<Recurring>,
    pub tax_behavior: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Recurring {
    pub interval: String,
    pub interval_count: i64,
    pub usage_type: String,
}

#[derive(Debug, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub status: String,
    pub cancel_at: Option<i64>,
    pub cancel_at_period_end: bool,
    pub items: List<SubscriptionItem>,
}

#[derive(Debug, Deserialize)]
pub struct SubscriptionItem {
    pub price: Price,
    pub current_period_end: i64,
}

impl<T: std::fmt::Debug> std::fmt::Debug for List<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.data.fmt(f)
    }
}

pub struct Stripe {
    client: Client,
    url: Url,
    key: SecretString,
}

impl Stripe {
    pub fn from_env(env: &Env, key: SecretString) -> Result<Self, ConfigError> {
        let setting = "FEED_STRIPE_URL";
        let url: Option<Url> = env.optional(setting)?;
        let invalid = |reason: String| ConfigError::Invalid {
            key: setting.to_owned(),
            reason,
        };
        let real = url.is_none();
        let url = match url {
            Some(url) => url,
            None => API
                .parse()
                .map_err(|error: url::ParseError| invalid(error.to_string()))?,
        };
        let client = Client::builder()
            .user_agent("feed")
            // Only a stand-in for tests may do without.
            .https_only(real)
            .redirect(Policy::none())
            .timeout(TIMEOUT)
            .build()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(Self { client, url, key })
    }

    fn request(&self, method: Method, path: &[&str]) -> RequestBuilder {
        let mut url = self.url.clone();
        // Escapes each part, so an id cannot turn into another path.
        if let Ok(mut parts) = url.path_segments_mut() {
            parts.clear().push("v1").extend(path);
        }
        self.client
            .request(method, url)
            .bearer_auth(self.key.expose_secret())
            .header("Stripe-Version", VERSION)
    }

    async fn send<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, StripeError> {
        let response = request.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response.json().await?);
        }
        let problem = response
            .json::<Failure>()
            .await
            .map(|failure| failure.error);
        let problem = problem.unwrap_or_default();
        Err(StripeError::Refused {
            status,
            code: problem.code.unwrap_or_default(),
            message: problem.message.unwrap_or_default(),
        })
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T, StripeError> {
        Self::send(self.request(Method::GET, path).query(query)).await
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &[&str],
        form: &HashMap<&str, &str>,
    ) -> Result<T, StripeError> {
        Self::send(self.request(Method::POST, path).form(form)).await
    }

    /// What can be subscribed to for a product now.
    pub async fn prices(&self, product: &str) -> Result<Vec<Price>, StripeError> {
        let query = [
            ("product", product),
            ("active", "true"),
            ("type", "recurring"),
            ("limit", "100"),
        ];
        let found: List<Price> = self.get(&["prices"], &query).await?;
        Ok(found.data)
    }

    pub async fn create_customer(
        &self,
        email: &str,
        tenant: &str,
    ) -> Result<Customer, StripeError> {
        let form = HashMap::from([("email", email), ("metadata[tenant]", tenant)]);
        self.post(&["customers"], &form).await
    }

    pub async fn customer(&self, id: &str) -> Result<Customer, StripeError> {
        self.get(&["customers", id], &[]).await
    }

    /// Cancels the customer's subscriptions, too, at once.
    pub async fn delete_customer(&self, id: &str) -> Result<Customer, StripeError> {
        Self::send(self.request(Method::DELETE, &["customers", id])).await
    }

    /// All that have not ended.
    pub async fn subscriptions(&self, customer: &str) -> Result<Vec<Subscription>, StripeError> {
        let query = [("customer", customer), ("limit", "100")];
        let found: List<Subscription> = self.get(&["subscriptions"], &query).await?;
        Ok(found.data)
    }

    /// Closes the order pages that the customer has open, so that nobody orders
    /// twice.
    pub async fn close_checkouts(&self, customer: &str) -> Result<(), StripeError> {
        let query = [("customer", customer), ("status", "open"), ("limit", "100")];
        let open: List<Page> = self.get(&["checkout", "sessions"], &query).await?;
        for page in open.data {
            let path = ["checkout", "sessions", &page.id, "expire"];
            let _: Page = self.post(&path, &HashMap::new()).await?;
        }
        Ok(())
    }

    /// A page to order `price` on.
    pub async fn open_checkout(
        &self,
        customer: &str,
        tenant: &str,
        price: &str,
        success_url: &str,
        cancel_url: &str,
        with_tax: bool,
    ) -> Result<Page, StripeError> {
        let mut form = HashMap::from([
            ("mode", "subscription"),
            ("customer", customer),
            ("client_reference_id", tenant),
            ("line_items[0][price]", price),
            ("line_items[0][quantity]", "1"),
            ("subscription_data[metadata][tenant]", tenant),
            ("success_url", success_url),
            ("cancel_url", cancel_url),
        ]);
        if with_tax {
            form.extend([
                ("automatic_tax[enabled]", "true"),
                ("tax_id_collection[enabled]", "true"),
                // Both of the above need what the customer enters there.
                ("customer_update[address]", "auto"),
                ("customer_update[name]", "auto"),
            ]);
        }
        self.post(&["checkout", "sessions"], &form).await
    }

    /// A page to change or cancel a subscription, and to see invoices.
    pub async fn open_portal(&self, customer: &str, return_url: &str) -> Result<Page, StripeError> {
        let form = HashMap::from([("customer", customer), ("return_url", return_url)]);
        self.post(&["billing_portal", "sessions"], &form).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `stripe-mock` is by Stripe. It refuses unknown paths and parameters, and
    /// answers with an example of what the real one sends.
    #[tokio::test]
    #[ignore = "needs scripts/test-db.sh"]
    async fn requests_and_answers_are_as_stripe_describes_them() {
        let env = Env::from_fn(|key| {
            let port = std::env::var("FEED_TEST_STRIPE_PORT").unwrap();
            (key == "FEED_STRIPE_URL").then(|| format!("http://127.0.0.1:{port}"))
        });
        let stripe = Stripe::from_env(&env, SecretString::from("sk_test_123")).unwrap();
        let prices = stripe.prices("prod_1").await.unwrap();
        assert!(!prices.is_empty());
        let customer = stripe.create_customer("a@example.com", "1").await.unwrap();
        assert!(!customer.deleted);
        assert!(!stripe.customer(&customer.id).await.unwrap().deleted);
        let subscriptions = stripe.subscriptions(&customer.id).await.unwrap();
        assert!(!subscriptions.is_empty());
        stripe.close_checkouts(&customer.id).await.unwrap();
        let page = "https://feed.test/app/billing";
        for with_tax in [false, true] {
            stripe
                .open_checkout(&customer.id, "1", "price_1", page, page, with_tax)
                .await
                .unwrap();
        }
        let portal = stripe.open_portal(&customer.id, page).await.unwrap();
        assert!(portal.url.is_some());
        assert!(stripe.delete_customer(&customer.id).await.unwrap().deleted);

        // That it does refuse, and that the reason is kept.
        let wrong = HashMap::from([("no_such_parameter", "1")]);
        let refused = stripe.post::<Customer>(&["customers"], &wrong).await;
        let Err(StripeError::Refused {
            status, message, ..
        }) = refused
        else {
            panic!("an unknown parameter was accepted");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(message.contains("not allowed"), "{message}");
        // An id is always one part of the path.
        assert!(stripe.customer("../customers").await.is_err());
    }
}
