//! Immediate cancellation and prorated refunds used by SaaS workspace deletion.
use reqwest::{Client, Method};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

struct Stripe {
    client: Client,
    base: String,
    key: String,
}

impl Stripe {
    fn configured() -> Result<Self, ()> {
        let key = std::env::var("STRIPE_API_SECRET").map_err(|_| ())?;
        if key.is_empty()
            || std::env::var("STRIPE_WEBHOOK_SECRET")
                .unwrap_or_default()
                .is_empty()
        {
            return Err(());
        }
        #[cfg(not(test))]
        let base = "https://api.stripe.com/v1".to_owned();
        #[cfg(test)]
        let base = format!(
            "http://127.0.0.1:{}/v1",
            std::env::var("BB_STRIPE_FIXTURE_PORT")
                .map_err(|_| ())?
                .parse::<u16>()
                .map_err(|_| ())?
        );
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| ())?;
        Ok(Self { client, base, key })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<Value, ()> {
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().copied())
            .finish();
        let mut url = format!("{}/{path}", self.base);
        if method == Method::GET {
            url.push('?');
            url.push_str(&query);
        }
        let mut req = self
            .client
            .request(method.clone(), url)
            .bearer_auth(&self.key)
            .header("Stripe-Version", "2026-11-18.endive");
        if method == Method::POST {
            let key = data_encoding::HEXLOWER.encode(&Sha256::digest(query.as_bytes()));
            req = req.header("Idempotency-Key", key);
        }
        if method != Method::GET {
            req = req
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(query);
        }
        let response = req.send().await.map_err(|_| ())?;
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&response.bytes().await.map_err(|_| ())?).map_err(|_| ())?;
        if status.is_success()
            || (method == Method::POST
                && status == reqwest::StatusCode::BAD_REQUEST
                && body["error"]["type"] == "invalid_request_error")
        {
            Ok(body)
        } else {
            Err(())
        }
    }

    async fn refund(&self, ws: &str, sub: &str, customer: &str, total: i64) -> Result<(), ()> {
        let mut remaining = total;
        let mut cursor = String::new();
        loop {
            let mut args = vec![("customer", customer), ("limit", "20")];
            if !cursor.is_empty() {
                args.push(("starting_after", &cursor));
            }
            let page = self.request(Method::GET, "charges", &args).await?;
            let charges = page["data"].as_array().ok_or(())?;
            for charge in charges {
                if charge["paid"] != true || charge["refunded"] == true {
                    continue;
                }
                let available = charge["amount"]
                    .as_i64()
                    .ok_or(())?
                    .checked_sub(charge["amount_refunded"].as_i64().unwrap_or_default())
                    .ok_or(())?;
                let amount = remaining.min(available);
                if amount <= 0 {
                    continue;
                }
                let id = charge["id"].as_str().ok_or(())?;
                let value = amount.to_string();
                let result = self
                    .request(
                        Method::POST,
                        "refunds",
                        &[
                            ("charge", id),
                            ("amount", &value),
                            ("reason", "requested_by_customer"),
                            ("metadata[workspace]", ws),
                            ("metadata[stripe_subscription]", sub),
                            (
                                "metadata[refund_reason]",
                                "subscription_cancellation_proration",
                            ),
                            ("metadata[total_balance_refund]", &total.to_string()),
                            ("metadata[partial_refund_amount]", &value),
                        ],
                    )
                    .await?;
                // A rejected charge can be skipped. An ambiguous outcome must
                // stop the loop before another charge receives the same credit.
                if result["error"]["type"] == "invalid_request_error" {
                    continue;
                }
                if result["object"] != "refund" || result["amount"] != amount {
                    return Err(());
                }
                remaining -= amount;
                if remaining == 0 {
                    return Ok(());
                }
            }
            if page["has_more"] != true {
                return Err(());
            }
            let last = charges.last().and_then(|c| c["id"].as_str()).ok_or(())?;
            if last == cursor {
                return Err(());
            }
            cursor = last.to_string();
        }
    }
}

pub(super) async fn cancel(ws: &str, id: &str) -> Result<(), ()> {
    let stripe = Stripe::configured()?;
    if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(());
    }
    let sub = stripe
        .request(
            Method::DELETE,
            &format!("subscriptions/{id}"),
            &[
                ("invoice_now", "true"),
                ("prorate", "true"),
                ("expand[0]", "customer"),
                ("cancellation_details[feedback]", "other"),
                ("cancellation_details[comment]", "Delete workspace"),
            ],
        )
        .await?;
    let customer = sub["customer"]["id"]
        .as_str()
        .or_else(|| sub["customer"].as_str())
        .filter(|v| !v.is_empty())
        .ok_or(())?;
    if sub["id"] != id {
        return Err(());
    }
    let invoices = stripe
        .request(
            Method::GET,
            "invoices",
            &[
                ("subscription", id),
                ("customer", customer),
                ("status", "draft"),
                ("limit", "1"),
            ],
        )
        .await?;
    let lines = invoices["data"][0]["lines"]["data"].as_array().ok_or(())?;
    if lines.first().is_none_or(|l| l["period"].is_null()) {
        return Err(());
    }
    let total = lines
        .iter()
        .filter_map(|line| line["amount"].as_i64())
        .filter(|&amount| amount < 0)
        .try_fold(0i64, |sum, amount| sum.checked_sub(amount))
        .ok_or(())?;
    if total < 100 {
        return Ok(());
    }
    stripe.refund(ws, id, customer, total).await
}
