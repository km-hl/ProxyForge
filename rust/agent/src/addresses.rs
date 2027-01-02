//! Route selection sends no datagrams. External NAT probes require explicit opt-in.
use reqwest::{blocking::Client, redirect, retry};
use std::{
    io::Read,
    net::{IpAddr, UdpSocket},
    time::{Duration, Instant},
};

pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(v.octets(), [0|224..=255,..] | [100,64..=127,..] | [198,18..=19,..]
                    | [192,0,0,0..=8|11..=255] | [192,88,99,_])
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            // Currently allocated global unicast space, excluding special-use blocks.
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

fn route(bind: &str, target: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(target).ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|ip| public(*ip))
}

pub fn local() -> [Option<IpAddr>; 2] {
    [
        route("0.0.0.0:0", "192.0.2.1:80"),
        route("[::]:0", "[2001:db8::1]:80"),
    ]
}

fn lookup(client: &Client, url: &str) -> Option<String> {
    let response = client.get(url).send().ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut body = String::new();
    response.take(129).read_to_string(&mut body).ok()?;
    (body.len() <= 128).then_some(body)
}

#[derive(Default)]
pub struct Cache {
    refreshed: [Option<Instant>; 2],
    values: [Option<IpAddr>; 2],
}

impl Cache {
    fn resolve(
        &mut self,
        mut ips: [Option<IpAddr>; 2],
        now: Instant,
        mut read: impl FnMut(&str) -> Option<String>,
    ) -> Vec<IpAddr> {
        for (i, sources) in [
            ["https://api4.ipify.org", "https://ipv4.icanhazip.com"],
            ["https://api6.ipify.org", "https://ipv6.icanhazip.com"],
        ]
        .iter()
        .enumerate()
        {
            if ips[i].is_some() {
                continue;
            }
            let ttl = if self.values[i].is_some() { 600 } else { 60 };
            if self.refreshed[i].is_none_or(|t| now.duration_since(t) >= Duration::from_secs(ttl)) {
                self.refreshed[i] = Some(now);
                self.values[i] = sources.iter().find_map(|url| {
                    let ip = read(url)?.trim().parse::<IpAddr>().ok()?;
                    (ip.is_ipv6() == (i == 1) && public(ip)).then_some(ip)
                });
            }
            ips[i] = self.values[i];
        }
        ips.into_iter().flatten().collect()
    }

    pub fn probe(&mut self, ips: [Option<IpAddr>; 2]) -> Vec<IpAddr> {
        let mut client = None;
        self.resolve(ips, Instant::now(), |url| {
            let http = client.get_or_insert_with(|| {
                Client::builder()
                    .no_proxy()
                    .https_only(true)
                    .redirect(redirect::Policy::none())
                    .retry(retry::never())
                    .timeout(Duration::from_secs(3))
                    .build()
                    .ok()
            });
            lookup(http.as_ref()?, url)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_public_sources() {
        for value in [
            "127.0.0.1",
            "192.0.2.1",
            "100.64.0.1",
            "10.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!public(value.parse().unwrap()))
        }
    }
    #[test]
    fn family_fallback_cache_and_expiry() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let mut replies = ["::1", "8.8.8.8\n", "1.2.3.4", "2606:4700::1234"].into_iter();
        let ips = cache.resolve([None, None], now, |_| replies.next().map(String::from));
        assert_eq!(ips.len(), 2);
        assert!(ips[0].is_ipv4() && ips[1].is_ipv6());
        assert_eq!(ips, cache.resolve([None, None], now, |_| panic!()));
        let later = now + Duration::from_secs(600);
        assert!(cache.resolve([None, None], later, |_| None).is_empty());
        assert!(cache.resolve([None, None], later, |_| panic!()).is_empty());
    }
}
