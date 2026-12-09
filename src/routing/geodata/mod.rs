//! Zero-copy Protobuf wire reader and V2Ray/Xray `geoip.dat` / `geosite.dat` loaders.

pub mod error;
pub mod geoip;
pub mod geosite;
pub mod protobuf;
pub mod varint;

pub use error::ProtoError;
pub use geoip::{list_geoip_codes, load_geoip_country, GeoIpStats};
pub use geosite::{list_geosite_codes, load_geosite_category, GeoSiteStats};
pub use protobuf::{ProtoIter, ProtoVal};
pub use varint::{encode_varint, read_tag, read_varint, split_tag, WireType};
