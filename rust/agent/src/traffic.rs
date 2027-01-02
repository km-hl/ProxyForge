//! Python-compatible high water marks and durable, idempotent upload batches.
use crate::{
    config::{read_private, write_private},
    helper::{self, Helper, Service},
};
use proxyforge_protocol::{
    Error,
    Error::{InvalidConfig, InvalidProtocol},
    id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Read, net::SocketAddr, path::Path, time::Duration};
use uuid::Uuid;

const LIMIT: u64 = 8 * 1024 * 1024;
type Samples = BTreeMap<String, Counter>;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counter {
    raw_rx: u64,
    raw_tx: u64,
    epoch: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    resource_key: String,
    forward_rule_id: String,
    rx_delta: u64,
    tx_delta: u64,
    raw_rx: u64,
    raw_tx: u64,
    epoch: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    batch_id: String,
    sequence: u64,
    items: Vec<Delta>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    sequence: u64,
    counters: Samples,
    #[serde(default)]
    pending: Vec<Batch>,
}

fn resource(name: &str) -> Option<String> {
    if name.is_empty()
        || name.len() > 120
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return None;
    }
    if let Some(key) = name
        .strip_prefix("fwd_")
        .and_then(|s| s.strip_suffix("_tcp").or_else(|| s.strip_suffix("_udp")))
        && (1..=64).contains(&key.len())
    {
        return Some(format!("forward:{key}"));
    }
    if let Some(key) = name.strip_prefix("relay_")
        && (1..=64).contains(&key.len())
    {
        return Some(format!("relay:{key}"));
    }
    Some(format!("service:{name}"))
}

fn parse_metrics(text: &str, epoch: &str) -> Samples {
    let mut totals = Samples::new();
    for line in text.lines() {
        let Some((metric, rest)) = line.trim().split_once('{') else {
            continue;
        };
        let incoming = match metric {
            "gost_service_transfer_input_bytes_total" => true,
            "gost_service_transfer_output_bytes_total" => false,
            _ => continue,
        };
        let Some((labels, raw)) = rest.split_once('}') else {
            continue;
        };
        let Some(key) = labels.split(',').find_map(|s| {
            s.trim()
                .strip_prefix("service=\"")?
                .strip_suffix('"')
                .and_then(resource)
        }) else {
            continue;
        };
        let raw = raw.trim();
        let Some(n) = raw.parse::<u64>().ok().or_else(|| {
            raw.parse::<f64>()
                .ok()
                .filter(|x| x.is_finite() && *x >= 0.0)
                .map(|x| x as u64)
        }) else {
            continue;
        };
        let item = totals.entry(key).or_default();
        item.epoch = epoch.into();
        let count = if incoming {
            &mut item.raw_rx
        } else {
            &mut item.raw_tx
        };
        *count = count.saturating_add(n);
    }
    totals
}

fn scrape(meta: &Value) -> Option<Samples> {
    let addr: SocketAddr = meta["metrics_addr"].as_str()?.parse().ok()?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return None;
    }
    let epoch = meta["epoch"].as_str().unwrap_or("gost-0");
    if epoch.len() > 64 {
        return None;
    }
    let http = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?;
    let response = http.get(format!("http://{addr}/metrics")).send().ok()?;
    if response.status() != 200 {
        return None;
    }
    let mut text = String::new();
    response.take(1048577).read_to_string(&mut text).ok()?;
    (text.len() <= 1048576).then(|| parse_metrics(&text, epoch))
}

fn merge_users(samples: &mut Samples, output: &Value) {
    let Some(totals) = output["totals"].as_object() else {
        return;
    };
    for (key, v) in totals {
        if !key
            .strip_prefix("subuser:")
            .and_then(|s| s.parse::<u16>().ok())
            .is_some_and(|id| id > 0)
        {
            continue;
        }
        let epoch = v["epoch"]
            .as_str()
            .or(output["epoch"].as_str())
            .unwrap_or("nft-0");
        if let (Some(rx), Some(tx)) = (v["rx_bytes"].as_u64(), v["tx_bytes"].as_u64())
            && epoch.len() <= 64
        {
            samples.insert(
                key.clone(),
                Counter {
                    raw_rx: rx,
                    raw_tx: tx,
                    epoch: epoch.into(),
                },
            );
        }
    }
}

fn collect() -> Samples {
    let mut samples = helper::trusted_file(
        Path::new("/var/lib/proxyforge-runtime/services/gost/metrics.json"),
        4096,
    )
    .and_then(|b| serde_json::from_slice(&b).ok())
    .as_ref()
    .and_then(scrape)
    .unwrap_or_default();
    if let Ok(reply) = Helper::system()
        .connect()
        .and_then(|c| c.service(Service::Counters, || Ok(())))
    {
        merge_users(&mut samples, &reply["output"]);
    }
    samples
}

impl State {
    fn load(path: &Path) -> Result<Self, Error> {
        if !path.try_exists().map_err(|_| InvalidConfig)? {
            return Ok(Self::default());
        }
        let state: Self =
            serde_json::from_slice(&read_private(path, LIMIT)?).map_err(|_| InvalidConfig)?;
        if state.pending.len() > 64
            || state
                .pending
                .iter()
                .any(|b| !id(&b.batch_id) || b.items.len() > 64 || b.sequence > state.sequence)
        {
            return Err(InvalidConfig);
        }
        Ok(state)
    }
    fn save(&self, path: &Path) -> Result<(), Error> {
        let bytes = serde_json::to_vec(self).map_err(|_| InvalidConfig)?;
        if bytes.len() as u64 > LIMIT {
            return Err(InvalidConfig);
        }
        write_private(path, &bytes)
    }
    fn sample(&mut self, samples: Samples) -> Result<(), Error> {
        let mut items = Vec::new();
        for (key, next) in samples {
            let last = self.counters.get(&key).filter(|v| v.epoch == next.epoch);
            let delta = |raw: u64, old| raw.checked_sub(old).unwrap_or(raw);
            let rx = delta(next.raw_rx, last.map_or(0, |v| v.raw_rx));
            let tx = delta(next.raw_tx, last.map_or(0, |v| v.raw_tx));
            if rx != 0 || tx != 0 {
                if self.pending.len() == 64 {
                    break;
                }
                items.push(Delta {
                    resource_key: key.clone(),
                    forward_rule_id: key.strip_prefix("forward:").unwrap_or("").into(),
                    raw_rx: next.raw_rx,
                    raw_tx: next.raw_tx,
                    rx_delta: rx,
                    tx_delta: tx,
                    epoch: next.epoch.clone(),
                });
            }
            self.counters.insert(key, next);
            if items.len() == 48 {
                self.enqueue(std::mem::take(&mut items))?
            }
        }
        if !items.is_empty() {
            self.enqueue(items)?
        }
        Ok(())
    }
    fn enqueue(&mut self, items: Vec<Delta>) -> Result<(), Error> {
        self.sequence = self.sequence.checked_add(1).ok_or(InvalidConfig)?;
        self.pending.push(Batch {
            batch_id: Uuid::new_v4().simple().to_string(),
            sequence: self.sequence,
            items,
        });
        Ok(())
    }
}

pub(crate) fn flush(
    path: &Path,
    instance: &str,
    send: impl FnMut(&Value) -> Result<Value, Error>,
) -> Result<(), Error> {
    update(
        &path.with_file_name("traffic-state.json"),
        instance,
        collect(),
        send,
    )
}

fn update(
    path: &Path,
    instance: &str,
    samples: Samples,
    mut send: impl FnMut(&Value) -> Result<Value, Error>,
) -> Result<(), Error> {
    let mut state = State::load(path)?;
    if !samples.is_empty() {
        state.sample(samples)?;
        state.save(path)?;
    }
    while let Some(batch) = state.pending.first() {
        let payload = json!({"instance_id":instance,"batch_id":batch.batch_id,"sequence":batch.sequence,"items":batch.items});
        let ack = send(&payload)?;
        if ack["status"] != "ok"
            || !(ack["deduplicated"] == true || ack["accepted"] == batch.items.len())
        {
            return Err(InvalidProtocol);
        }
        state.pending.remove(0);
        state.save(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epoch_rollover_and_restart() {
        let mut state = State::default();
        for (epoch, count, expected) in [("a", 10, 10), ("a", 14, 4), ("a", 3, 3), ("b", 5, 5)] {
            let mut s = Samples::new();
            merge_users(
                &mut s,
                &json!({"epoch":epoch,"totals":{"subuser:1":{"rx_bytes":count,"tx_bytes":0}}}),
            );
            state.sample(s).unwrap();
            assert_eq!(state.pending.last().unwrap().items[0].rx_delta, expected);
        }
    }
    #[test]
    fn persist_and_ack() {
        let path = std::env::temp_dir().join(Uuid::new_v4().simple().to_string());
        let metrics = r#"gost_service_transfer_input_bytes_total{service="fwd_test_tcp"} 1e2
gost_service_transfer_input_bytes_total{service="fwd_test_udp"} 15
gost_service_transfer_output_bytes_total{service="relay_demo"} 9"#;
        let mut first = Value::Null;
        assert!(
            update(&path, "test", parse_metrics(metrics, "one"), |v| {
                assert!(path.exists());
                assert_eq!(v["items"][0]["rx_delta"], 115);
                first = v.clone();
                Err(Error::AgentConnectionError)
            })
            .is_err()
        );
        update(&path, "test", parse_metrics(metrics, "one"), |v| {
            assert_eq!(v, &first);
            Ok(json!({"status":"ok","deduplicated":true}))
        })
        .unwrap();
        assert!(State::load(&path).unwrap().pending.is_empty());
        std::fs::remove_file(path).unwrap();
        assert!(scrape(&json!({"metrics_addr":"192.0.2.1:8080"})).is_none());
    }
    #[test]
    fn saturated_queue_never_advances_unrecorded_counters() {
        let mut state = State::default();
        for v in 1..=65 {
            state
                .sample(BTreeMap::from([(
                    "subuser:1".into(),
                    Counter {
                        raw_rx: v,
                        ..Default::default()
                    },
                )]))
                .unwrap();
        }
        assert_eq!(state.pending.len(), 64);
        assert_eq!(state.counters["subuser:1"].raw_rx, 64);
    }
}
