//! Subscription metadata headers, auto-detecting body parser, deep-link unwrapping, and fetchers.

mod fetch_common;
pub mod fetcher;
pub mod headers;
mod headers_hpw;
pub mod headers_meta;
mod headers_sanitize;
mod http_chunked;
pub mod http_parse;
pub mod json_sub;
mod json_sub_extra;
mod json_sub_meta;
pub mod linux_fetch;
pub mod meta;
pub mod parser;
pub mod ssrf_guard;
pub mod unwrap;
pub mod url;
pub mod winhttp_fetch;

pub use fetcher::{
    build_http11_get_request, fetch_over_stream, SubscriptionRequestOptions, DEFAULT_SUB_UA,
};
pub use headers::{decode_header_value, SubscriptionMeta};
pub use headers_meta::{
    parse_bool_header, parse_content_disposition_name, sanitize_info_url, sanitize_provider_id,
    sanitize_routing_value, sanitize_theme_url,
};
pub use http_parse::{parse_http_response, HttpResponseParts};
pub use json_sub::try_parse_json_subscription;
pub use parser::{parse_subscription_body, parse_subscription_body_stats};
pub use unwrap::{extract_html_redirector_sub_url, unwrap_subscription_input_url};
pub use url::{parse_http_url, ParsedHttpUrl};
pub use winhttp_fetch::{
    fetch_https_subscription, fetch_https_subscription_with_fallback, FetchedSubscription,
};
