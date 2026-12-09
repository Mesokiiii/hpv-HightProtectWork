//! Zero-dependency VPN URI and subscription engine (`vless`, `vmess`, `trojan`,
//! `ss`, `wireguard`, `hysteria2`, `pqnative`, plus HTTP/1.1 subscription parsing).

pub mod error;
pub mod partner;
pub mod schemes;
pub mod sub;
pub mod uri;

#[cfg(test)]
mod tests;

pub use error::ProtocolError;
pub use schemes::parse_proxy_uri;
pub use sub::{
    build_http11_get_request, fetch_https_subscription, fetch_over_stream, parse_http_response,
    parse_http_url, parse_subscription_body, parse_subscription_body_stats, FetchedSubscription,
    HttpResponseParts, ParsedHttpUrl, SubscriptionMeta, SubscriptionRequestOptions,
};
pub use uri::{
    decode_base64_flexible, encode_base64, encode_base64_url_nopad, parse_host_port,
    percent_decode, ProxyKind, QueryIter, ServerProfile,
};
