use std::sync::atomic::{AtomicBool, Ordering};

use crate::hunt::registry::HttpGet;

pub(crate) struct RegistryHttp<'a> {
    pub client: &'a dyn HttpGet,
    pub allowed: &'a [String],
    pub blocked: AtomicBool,
}

#[async_trait::async_trait]
impl HttpGet for RegistryHttp<'_> {
    async fn get(&self, url: &str) -> Result<(u16, Vec<u8>), String> {
        if reqwest::Url::parse(url)
            .ok()
            .is_some_and(|url| self.allowed.contains(&url.origin().ascii_serialization()))
        {
            self.client.get(url).await
        } else {
            self.blocked.store(true, Ordering::Relaxed);
            Err("registry origin refused by repository policy".into())
        }
    }
}
