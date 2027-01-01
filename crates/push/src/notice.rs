//! What a notification says. Titles and summaries are by strangers: every
//! format here carries them as plain text.

use std::fmt::Write;

use feed_ingest::inbox::Item;
use feed_mail::Email;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use uuid::Uuid;

/// ntfy turns longer messages into attachments.
const NTFY_MESSAGE: usize = 3500;
const NTFY_TITLE: usize = 200;
const NTFY_LINES: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Test,
    Alert,
    Daily,
    Weekly,
}

pub struct Notice<'a> {
    pub kind: Kind,
    /// The most important ones.
    pub items: &'a [Item],
    /// There can be more than `items`.
    pub total: i64,
    /// Where the app is.
    pub app: &'a Url,
}

impl Notice<'_> {
    fn headline(&self) -> String {
        let priority = match self.kind {
            Kind::Test => return "Push works".to_owned(),
            Kind::Alert => "P1",
            Kind::Daily => "P2",
            Kind::Weekly => "P3",
        };
        match (self.kind, self.items) {
            (Kind::Alert, [item]) if self.total <= 1 => format!("P1: {}", item.title),
            (Kind::Alert, _) => format!("{} items are P1", self.total),
            _ => {
                let period = if self.kind == Kind::Daily {
                    "Daily"
                } else {
                    "Weekly"
                };
                let plural = if self.total == 1 { "" } else { "s" };
                // Counting stops at 1000.
                let more = if self.total >= 1000 { " or more" } else { "" };
                format!(
                    "{period} digest: {}{more} {priority} item{plural}",
                    self.total
                )
            }
        }
    }

    /// The page in the app that shows this.
    fn page(&self) -> String {
        let path = match (self.kind, self.items) {
            (Kind::Test, _) => "app/notifications".to_owned(),
            (Kind::Alert, [item]) => item_path(item.id),
            (Kind::Alert, _) => "app?p=1".to_owned(),
            (Kind::Daily, _) => "app/digest".to_owned(),
            (Kind::Weekly, _) => "app/digest?week".to_owned(),
        };
        format!("{}{path}", self.app)
    }

    pub fn ntfy(&self, topic: &str) -> Value {
        let message = match (self.kind, self.items) {
            (Kind::Test, _) => "P1 items will arrive here.".to_owned(),
            (_, [item]) if self.total <= 1 => {
                let text = item.summary.as_deref().unwrap_or(&item.excerpt);
                let text = if self.kind == Kind::Alert {
                    text.to_owned()
                } else {
                    format!("{}\n{text}", item.title)
                };
                cut(&format!("{text}\n{}", source(item)), NTFY_MESSAGE).to_owned()
            }
            _ => self.list(),
        };
        let mut body = json!({
            "topic": topic,
            "title": cut(&self.headline(), NTFY_TITLE),
            "message": message,
            "priority": match self.kind {
                Kind::Alert => 4,
                Kind::Test | Kind::Daily => 3,
                Kind::Weekly => 2,
            },
            "click": self.page(),
        });
        if let (Kind::Alert, [Item { url: Some(url), .. }]) = (self.kind, self.items) {
            body["actions"] = json!([{ "action": "view", "label": "Open original", "url": url }]);
        }
        body
    }

    fn list(&self) -> String {
        let mut text = String::new();
        let mut shown = 0;
        for item in self.items.iter().take(NTFY_LINES) {
            let line = format!("• {} ({})\n", item.title, source(item));
            if text.len() + line.len() > NTFY_MESSAGE {
                break;
            }
            text.push_str(&line);
            shown += 1;
        }
        let left = self.total - shown;
        if left > 0 {
            let _ = write!(text, "and {left} more");
        }
        text.trim_end().to_owned()
    }

    /// `id` stays the same if the notification is sent again.
    pub fn webhook(&self, id: i64) -> Value {
        let items: Vec<Value> = self
            .items
            .iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "title": item.title,
                    "url": item.url,
                    "source": item.feed,
                    "priority": item.priority,
                    "score": item.score,
                    "tier": item.tier,
                    "summary": item.summary,
                    "published_at": item.published_at.and_then(|at| at.format(&Rfc3339).ok()),
                    "page": format!("{}{}", self.app, item_path(item.id)),
                })
            })
            .collect();
        json!({
            "id": id.to_string(),
            "type": self.kind,
            // Part of what is signed, so that an old one can be told.
            "sent_at": OffsetDateTime::now_utc().format(&Rfc3339).ok(),
            "title": self.headline(),
            "total": self.total,
            "items": items,
            "page": self.page(),
        })
    }

    pub fn email(&self, to: String) -> Email {
        let mut body = String::new();
        for item in self.items {
            let _ = writeln!(body, "{}", item.title);
            if let Some(summary) = &item.summary {
                let _ = writeln!(body, "{summary}");
            }
            let _ = writeln!(body, "{}", source(item));
            if let Some(url) = &item.url {
                let _ = writeln!(body, "{url}");
            }
            body.push('\n');
        }
        let left = self.total - i64::try_from(self.items.len()).unwrap_or(i64::MAX);
        if left > 0 {
            let _ = writeln!(body, "And {left} more.\n");
        }
        let _ = write!(
            body,
            "Open in Feed: {}\n\nYou asked for these emails. Turn them off here:\n{}app/notifications\n",
            self.page(),
            self.app
        );
        Email {
            to,
            subject: cut(&self.headline(), NTFY_TITLE).to_owned(),
            body,
        }
    }
}

fn item_path(id: Uuid) -> String {
    format!("app/item?id={id}")
}

fn source(item: &Item) -> &str {
    item.feed.as_deref().unwrap_or("a former source")
}

/// The beginning of `text`, at most `most` bytes long.
fn cut(text: &str, most: usize) -> &str {
    &text[..text.floor_char_boundary(most)]
}

#[cfg(test)]
mod tests {
    use feed_ingest::inbox::Status;

    use super::*;

    fn item(title: &str) -> Item {
        Item {
            id: Uuid::nil(),
            feed_id: Uuid::nil(),
            feed: Some("Source".to_owned()),
            url: Some("https://a.example/1".to_owned()),
            title: title.to_owned(),
            excerpt: "Begins so".to_owned(),
            duplicate_of: None,
            state: "classified".to_owned(),
            status: Status::Unread,
            priority: Some(1),
            suggested_priority: None,
            score: Some(80),
            tier: None,
            summary: None,
            published_at: None,
            delivered_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn notice<'a>(kind: Kind, items: &'a [Item], total: i64, app: &'a Url) -> Notice<'a> {
        Notice {
            kind,
            items,
            total,
            app,
        }
    }

    #[test]
    fn a_single_alert_says_what_it_is_about() {
        let app = "https://feed.example/".parse().unwrap();
        let items = [item("Flaw in X")];
        let body = notice(Kind::Alert, &items, 1, &app).ntfy("t");
        assert_eq!(body["title"], "P1: Flaw in X");
        assert_eq!(body["message"], "Begins so\nSource");
        assert_eq!(
            body["click"],
            "https://feed.example/app/item?id=00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(body["actions"][0]["url"], "https://a.example/1");
    }

    #[test]
    fn many_items_become_one_short_message() {
        let app = "https://feed.example/".parse().unwrap();
        let items: Vec<Item> = (0..50).map(|_| item(&"é".repeat(500))).collect();
        let body = notice(Kind::Daily, &items, 1000, &app).ntfy("t");
        assert_eq!(body["title"], "Daily digest: 1000 or more P2 items");
        let message = body["message"].as_str().unwrap();
        // ntfy allows 4096 bytes.
        assert!(message.len() < 4000, "{}", message.len());
        assert!(message.ends_with("and 997 more"), "{message}");
        let long = [item(&"é".repeat(500))];
        let body = notice(Kind::Alert, &long, 1, &app).ntfy("t");
        assert!(body["title"].as_str().unwrap().len() <= 200);
    }

    #[test]
    fn an_email_lists_everything_and_says_how_to_stop_it() {
        let app = "https://feed.example/".parse().unwrap();
        let items = [item("One"), item("Two")];
        let email = notice(Kind::Weekly, &items, 5, &app).email("a@b.example".to_owned());
        assert_eq!(email.subject, "Weekly digest: 5 P3 items");
        assert!(
            email
                .body
                .starts_with("One\nSource\nhttps://a.example/1\n\nTwo\n")
        );
        assert!(email.body.contains("And 3 more."));
        assert!(
            email
                .body
                .ends_with("https://feed.example/app/notifications\n")
        );
    }
}
