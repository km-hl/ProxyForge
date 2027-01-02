use Error::{AgentConnectionError, InvalidConfig};
use proxyforge_protocol::{Error, RESPONSE_LIMIT, limit, post_error};
use reqwest::{Certificate, Url, blocking::Client, redirect, retry};
use serde_json::Value;
use std::{fs, io::Read, path::Path, time::Duration};

#[derive(Clone)]
pub struct Controller {
    pub origin: String,
    http: Client,
}
impl Controller {
    pub fn new(server: &str, dev: bool, ca: Option<&Path>) -> Result<Self, Error> {
        let url = Url::parse(server).map_err(|_| InvalidConfig)?;
        let origin = server.strip_suffix('/').unwrap_or(server);
        let authority = origin.split_once("://").ok_or(InvalidConfig)?.1;
        if authority.contains(['@', '/', '\\', '?', '#'])
            || server.chars().any(|c| c.is_control() || c.is_whitespace())
            || url.host().is_none()
            || url.port() == Some(0)
            || url.path() != "/"
            || !(url.scheme() == "https"
                || (dev
                    && url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))))
        {
            return Err(InvalidConfig);
        }
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .timeout(Duration::from_secs(15));
        if let Some(path) = ca {
            let pem = fs::read(path).map_err(|_| InvalidConfig)?;
            let roots = Certificate::from_pem_bundle(&pem).map_err(|_| InvalidConfig)?;
            if roots.is_empty() {
                return Err(InvalidConfig);
            }
            builder = builder.tls_built_in_root_certs(false);
            for root in roots {
                builder = builder.add_root_certificate(root)
            }
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            http: builder.build().map_err(|_| InvalidConfig)?,
        })
    }

    pub fn post(&self, path: &str, payload: &Value, bearer: Option<&str>) -> Result<Value, Error> {
        self.post_with_timeout(path, payload, bearer, Duration::from_secs(15))
    }

    pub(crate) fn post_with_timeout(
        &self,
        path: &str,
        payload: &Value,
        bearer: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, Error> {
        let max = limit(path).ok_or(Error::InvalidProtocol)?;
        let body = serde_json::to_vec(payload).map_err(|_| Error::InvalidProtocol)?;
        if body.len() > max {
            return Err(AgentConnectionError);
        }
        let mut request = self
            .http
            .post(format!("{}{path}", self.origin))
            .header("Content-Type", "application/json")
            .timeout(timeout)
            .body(body);
        if let Some(token) = bearer {
            request = request.bearer_auth(token)
        }
        let response = request.send().map_err(|_| AgentConnectionError)?;
        if !response.status().is_success() {
            return Err(post_error(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        response
            .take(RESPONSE_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AgentConnectionError)?;
        if bytes.len() > RESPONSE_LIMIT {
            return Err(AgentConnectionError);
        }
        let result: Value = serde_json::from_slice(&bytes).map_err(|_| AgentConnectionError)?;
        if !result.is_object() {
            return Err(AgentConnectionError);
        }
        Ok(result)
    }
}
