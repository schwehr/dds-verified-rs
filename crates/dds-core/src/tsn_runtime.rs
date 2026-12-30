// Copyright 2026 Kurt Schwehr & Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! OMG DDS-TSN 1.0 (`dds-tsn_definitions_nonamespace.xsd`) XML parser, IEEE 802.1Qbv
//! Time-Aware Shaper (TAS) gate-control list, IEEE 802.1Qav Credit-Based Shaper (CBS),
//! and IEEE 802.1CB FRER runtime coordinator.

#![forbid(unsafe_code)]

use dds_primitives::{
    DdsResult, Duration, ReturnCode, TimeAware, TrafficSpecification,
    TransmissionSelectionAlgorithm,
};
use std::collections::BTreeMap;

/// Maximum XML nesting depth accepted by [`TsnXmlParser`].
pub const MAX_XML_DEPTH: usize = 32;
/// Maximum raw XML input size (256 KiB) accepted by [`TsnXmlParser`].
pub const MAX_XML_BYTES: usize = 262_144;
/// Maximum total XML elements materialized by [`TsnXmlParser`].
pub const MAX_XML_NODES: usize = 2_048;
/// Maximum attributes per XML element.
pub const MAX_XML_ATTRS: usize = 32;

/// Parsed `<node>` from OMG DDS-TSN `<node_library>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TsnDeploymentNode {
    pub name: String,
    pub hostname: String,
    pub ipv4_address: Option<String>,
    pub ipv6_address: Option<String>,
    pub mac_address: Option<String>,
}

/// Talker vs Listener role in `<deployment_library><configuration><tsn>`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TsnEndpointKind {
    Talker,
    Listener,
}

/// Parsed `<tsn_talker>` or `<tsn_listener>` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TsnEndpointConfig {
    pub kind: TsnEndpointKind,
    pub name: String,
    pub stream_name: String,
    pub entity_ref: String,
    pub traffic_spec: Option<TrafficSpecification>,
    pub max_latency_ns: Option<u32>,
    pub num_seamless_trees: Option<u8>,
}

impl TsnEndpointConfig {
    /// Enforces strict IEEE 802.1Qcc / 802.1CB validation (`latest_transmit_offset < periodicity`, `num_seamless_trees >= 1`).
    pub fn validate_strict(&self) -> DdsResult<Option<u64>> {
        if self.num_seamless_trees == Some(0) {
            return Err(ReturnCode::InconsistentPolicy);
        }
        match self.traffic_spec {
            Some(ref spec) => Ok(Some(spec.validate_and_bps()?)),
            None => Ok(None),
        }
    }
}

/// Top-level parsed DDS-TSN 1.0 XML configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TsnDeploymentConfig {
    pub nodes: Vec<TsnDeploymentNode>,
    pub endpoints: Vec<TsnEndpointConfig>,
}

#[derive(Clone, Debug)]
struct XmlNode {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.tag == name)
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children.iter().filter(move |c| c.tag == name)
    }

    fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.trim())
    }
}

fn is_valid_mac(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 17 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if idx % 3 == 2 {
            if ch != b':' && ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Zero-dependency bounded recursive-descent XML parser for DDS-TSN 1.0 deployment designs.
pub struct TsnXmlParser;

impl TsnXmlParser {
    /// Parses a DDS-TSN XML document into [`TsnDeploymentConfig`].
    pub fn parse(xml: &str) -> DdsResult<TsnDeploymentConfig> {
        let root = parse_xml_root(xml)?;
        let mut cfg = TsnDeploymentConfig::default();

        for node_lib in root.children_named("node_library") {
            let _lib_name = node_lib
                .attrs
                .get("name")
                .filter(|s| !s.is_empty())
                .ok_or(ReturnCode::BadParameter)?;
            for n in node_lib.children_named("node") {
                let name = n
                    .attrs
                    .get("name")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .ok_or(ReturnCode::BadParameter)?;
                let hostname = n
                    .child_text("hostname")
                    .filter(|s| !s.is_empty())
                    .ok_or(ReturnCode::BadParameter)?
                    .to_owned();
                let mac_address = match n.child_text("mac_address") {
                    Some(m) => {
                        if !is_valid_mac(m) {
                            return Err(ReturnCode::BadParameter);
                        }
                        Some(m.to_owned())
                    }
                    None => None,
                };
                cfg.nodes.push(TsnDeploymentNode {
                    name,
                    hostname,
                    ipv4_address: n.child_text("ipv4_address").map(str::to_owned),
                    ipv6_address: n.child_text("ipv6_address").map(str::to_owned),
                    mac_address,
                });
            }
        }

        for dep_lib in root.children_named("deployment_library") {
            let _dep_lib_name = dep_lib
                .attrs
                .get("name")
                .filter(|s| !s.is_empty())
                .ok_or(ReturnCode::BadParameter)?;
            for dep in dep_lib.children_named("deployment") {
                let _dep_name = dep
                    .attrs
                    .get("name")
                    .filter(|s| !s.is_empty())
                    .ok_or(ReturnCode::BadParameter)?;
                let Some(conf_node) = dep.child("configuration") else {
                    continue;
                };
                for tsn_node in conf_node.children_named("tsn") {
                    for tk in tsn_node.children_named("tsn_talker") {
                        cfg.endpoints.push(parse_talker(tk)?);
                    }
                    for ls in tsn_node.children_named("tsn_listener") {
                        cfg.endpoints.push(parse_listener(ls)?);
                    }
                }
            }
        }
        Ok(cfg)
    }
}

fn parse_talker(n: &XmlNode) -> DdsResult<TsnEndpointConfig> {
    let name = n
        .attrs
        .get("name")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;
    let stream_name = n
        .attrs
        .get("stream_name")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;
    let entity_ref = n
        .attrs
        .get("datawriter_ref")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;

    let traffic_spec = if let Some(ts) = n.child("traffic_specification") {
        let per = ts.child("periodicity").ok_or(ReturnCode::BadParameter)?;
        let sec: i32 = per
            .child_text("sec")
            .unwrap_or("0")
            .parse()
            .map_err(|_| ReturnCode::BadParameter)?;
        let nanosec: u32 = per
            .child_text("nanosec")
            .unwrap_or("0")
            .parse()
            .map_err(|_| ReturnCode::BadParameter)?;
        let samples_per_period: u16 = ts
            .child_text("samples_per_period")
            .unwrap_or("1")
            .parse()
            .map_err(|_| ReturnCode::BadParameter)?;
        let max_bytes_per_sample: u16 = ts
            .child_text("max_bytes_per_sample")
            .unwrap_or("64")
            .parse()
            .map_err(|_| ReturnCode::BadParameter)?;
        let transmission_selection =
            parse_tsa(ts.child_text("transmission_selection").unwrap_or("0"))?;
        let time_aware = if let Some(ta) = ts.child("time_aware") {
            let earliest_transmit_offset_ns: u32 = ta
                .child_text("earliest_transmit_offset")
                .unwrap_or("0")
                .parse()
                .map_err(|_| ReturnCode::BadParameter)?;
            let latest_transmit_offset_ns: u32 = ta
                .child_text("latest_transmit_offset")
                .unwrap_or("0")
                .parse()
                .map_err(|_| ReturnCode::BadParameter)?;
            let jitter_ns: u32 = ta
                .child_text("jitter")
                .unwrap_or("0")
                .parse()
                .map_err(|_| ReturnCode::BadParameter)?;
            Some(TimeAware {
                earliest_transmit_offset_ns,
                latest_transmit_offset_ns,
                jitter_ns,
            })
        } else {
            None
        };
        let spec = TrafficSpecification {
            periodicity: Duration::new(sec, nanosec)?,
            samples_per_period,
            max_bytes_per_sample,
            transmission_selection,
            time_aware,
        };
        Some(spec)
    } else {
        None
    };

    let (num_seamless_trees, max_latency_ns) = parse_net_reqs(n)?;
    Ok(TsnEndpointConfig {
        kind: TsnEndpointKind::Talker,
        name,
        stream_name,
        entity_ref,
        traffic_spec,
        max_latency_ns,
        num_seamless_trees,
    })
}

fn parse_listener(n: &XmlNode) -> DdsResult<TsnEndpointConfig> {
    let name = n
        .attrs
        .get("name")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;
    let stream_name = n
        .attrs
        .get("stream_name")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;
    let entity_ref = n
        .attrs
        .get("datareader_ref")
        .cloned()
        .ok_or(ReturnCode::BadParameter)?;
    let (num_seamless_trees, max_latency_ns) = parse_net_reqs(n)?;
    Ok(TsnEndpointConfig {
        kind: TsnEndpointKind::Listener,
        name,
        stream_name,
        entity_ref,
        traffic_spec: None,
        max_latency_ns,
        num_seamless_trees,
    })
}

fn parse_net_reqs(n: &XmlNode) -> DdsResult<(Option<u8>, Option<u32>)> {
    if let Some(nr) = n.child("network_requirements") {
        let trees = match nr.child_text("num_seamless_trees") {
            Some(s) => Some(s.parse::<u8>().map_err(|_| ReturnCode::BadParameter)?),
            None => None,
        };
        let lat = match nr.child_text("max_latency") {
            Some(s) => Some(s.parse::<u32>().map_err(|_| ReturnCode::BadParameter)?),
            None => None,
        };
        Ok((trees, lat))
    } else {
        Ok((None, None))
    }
}

fn parse_tsa(raw: &str) -> DdsResult<TransmissionSelectionAlgorithm> {
    match raw {
        "0" | "STRICT_PRIORITY" => Ok(TransmissionSelectionAlgorithm::StrictPriority),
        "1" | "CREDIT_BASED_SHAPER" => Ok(TransmissionSelectionAlgorithm::CreditBasedShaper),
        "2" | "ENHANCED_TRANSMISSION_SELECTION" => {
            Ok(TransmissionSelectionAlgorithm::EnhancedTransmissionSelection)
        }
        "3" | "ATS_TRANSMISSION_SELECTION" => {
            Ok(TransmissionSelectionAlgorithm::AtsTransmissionSelection)
        }
        _ => Err(ReturnCode::BadParameter),
    }
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_xml_root(input: &str) -> DdsResult<XmlNode> {
    if input.len() > MAX_XML_BYTES {
        return Err(ReturnCode::OutOfResources);
    }
    let mut pos = 0usize;
    let mut node_count = 0usize;
    let b = input.as_bytes();
    skip_ws_and_misc(b, &mut pos)?;
    if pos >= b.len() || b[pos] != b'<' {
        return Err(ReturnCode::BadParameter);
    }
    let root = parse_element(input, b, &mut pos, 0, &mut node_count)?;
    skip_ws_and_misc(b, &mut pos)?;
    if pos != b.len() {
        return Err(ReturnCode::BadParameter);
    }
    Ok(root)
}

fn skip_ws_and_misc(b: &[u8], pos: &mut usize) -> DdsResult<()> {
    loop {
        while *pos < b.len() && b[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos + 1 < b.len() && b[*pos] == b'<' && b[*pos + 1] == b'?' {
            let rest = &b[*pos + 2..];
            let Some(end) = find_subslice(rest, b"?>") else {
                return Err(ReturnCode::BadParameter);
            };
            *pos += 2 + end + 2;
            continue;
        }
        if *pos + 3 < b.len() && b[*pos..].starts_with(b"<!--") {
            let rest = &b[*pos + 4..];
            let Some(end) = find_subslice(rest, b"-->") else {
                return Err(ReturnCode::BadParameter);
            };
            *pos += 4 + end + 3;
            continue;
        }
        break;
    }
    Ok(())
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_element(
    input: &str,
    b: &[u8],
    pos: &mut usize,
    depth: usize,
    node_count: &mut usize,
) -> DdsResult<XmlNode> {
    if depth > MAX_XML_DEPTH || *pos >= b.len() || b[*pos] != b'<' {
        return Err(ReturnCode::BadParameter);
    }
    *node_count += 1;
    if *node_count > MAX_XML_NODES {
        return Err(ReturnCode::OutOfResources);
    }
    *pos += 1;
    let tag_start = *pos;
    while *pos < b.len() && !b[*pos].is_ascii_whitespace() && b[*pos] != b'>' && b[*pos] != b'/' {
        *pos += 1;
    }
    if *pos == tag_start {
        return Err(ReturnCode::BadParameter);
    }
    let tag = input[tag_start..*pos].to_owned();
    let mut attrs = BTreeMap::new();

    let mut need_space = false;
    loop {
        let before_ws = *pos;
        while *pos < b.len() && b[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        let saw_ws = *pos > before_ws;
        if *pos >= b.len() {
            return Err(ReturnCode::BadParameter);
        }
        if *pos + 1 < b.len() && b[*pos] == b'/' && b[*pos + 1] == b'>' {
            *pos += 2;
            return Ok(XmlNode {
                tag,
                attrs,
                text: String::new(),
                children: Vec::new(),
            });
        }
        if b[*pos] == b'>' {
            *pos += 1;
            break;
        }
        if need_space && !saw_ws {
            return Err(ReturnCode::BadParameter);
        }
        if attrs.len() >= MAX_XML_ATTRS {
            return Err(ReturnCode::OutOfResources);
        }
        let ak_start = *pos;
        while *pos < b.len()
            && b[*pos] != b'='
            && b[*pos] != b'>'
            && b[*pos] != b'/'
            && !b[*pos].is_ascii_whitespace()
        {
            *pos += 1;
        }
        if *pos == ak_start {
            return Err(ReturnCode::BadParameter);
        }
        let attr_key = input[ak_start..*pos].to_owned();
        while *pos < b.len() && b[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= b.len() || b[*pos] != b'=' {
            return Err(ReturnCode::BadParameter);
        }
        *pos += 1;
        while *pos < b.len() && b[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= b.len() || (b[*pos] != b'"' && b[*pos] != b'\'') {
            return Err(ReturnCode::BadParameter);
        }
        let quote = b[*pos];
        *pos += 1;
        let av_start = *pos;
        while *pos < b.len() && b[*pos] != quote {
            *pos += 1;
        }
        if *pos >= b.len() {
            return Err(ReturnCode::BadParameter);
        }
        let attr_val = unescape_xml(&input[av_start..*pos]);
        *pos += 1;
        need_space = true;
        attrs.insert(attr_key, attr_val);
    }

    let mut text = String::new();
    let mut children = Vec::new();
    loop {
        let text_start = *pos;
        while *pos < b.len() && b[*pos] != b'<' {
            *pos += 1;
        }
        if *pos > text_start {
            text.push_str(&unescape_xml(&input[text_start..*pos]));
        }
        skip_ws_and_misc(b, pos)?;
        if *pos >= b.len() {
            return Err(ReturnCode::BadParameter);
        }
        if *pos + 1 < b.len() && b[*pos] == b'<' && b[*pos + 1] == b'/' {
            *pos += 2;
            let close_start = *pos;
            while *pos < b.len() && b[*pos] != b'>' && !b[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            let close_tag = &input[close_start..*pos];
            while *pos < b.len() && b[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if *pos >= b.len() || b[*pos] != b'>' || close_tag != tag {
                return Err(ReturnCode::BadParameter);
            }
            *pos += 1;
            return Ok(XmlNode {
                tag,
                attrs,
                text,
                children,
            });
        }
        if b[*pos] == b'<' {
            children.push(parse_element(input, b, pos, depth + 1, node_count)?);
        }
    }
}

/// IEEE 802.1Qbv Gate Control List (GCL) entry (`gate_mask` bit `i` = queue `i` open).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GateControlEntry {
    pub gate_mask: u8,
    pub time_interval_ns: u64,
}

/// IEEE 802.1Qbv Time-Aware Shaper (TAS) cyclic GCL scheduler with optional `base_time_ns`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeAwareShaper {
    cycle_time_ns: u64,
    base_time_ns: u64,
    schedule: Vec<GateControlEntry>,
}

impl TimeAwareShaper {
    pub fn new(schedule: Vec<GateControlEntry>) -> DdsResult<Self> {
        Self::with_base_time(schedule, 0)
    }

    pub fn with_base_time(schedule: Vec<GateControlEntry>, base_time_ns: u64) -> DdsResult<Self> {
        if schedule.is_empty() {
            return Err(ReturnCode::BadParameter);
        }
        let mut total = 0u64;
        for g in &schedule {
            if g.time_interval_ns == 0 {
                return Err(ReturnCode::BadParameter);
            }
            total = total
                .checked_add(g.time_interval_ns)
                .ok_or(ReturnCode::OutOfResources)?;
        }
        Ok(Self {
            cycle_time_ns: total,
            base_time_ns,
            schedule,
        })
    }

    #[must_use]
    pub const fn cycle_time_ns(&self) -> u64 {
        self.cycle_time_ns
    }

    #[must_use]
    pub const fn base_time_ns(&self) -> u64 {
        self.base_time_ns
    }

    #[must_use]
    pub fn schedule(&self) -> &[GateControlEntry] {
        &self.schedule
    }

    #[must_use]
    pub fn active_gate_mask(&self, time_ns: u64) -> u8 {
        if self.cycle_time_ns == 0 || time_ns < self.base_time_ns {
            return 0;
        }
        let mut rem = (time_ns - self.base_time_ns) % self.cycle_time_ns;
        for entry in &self.schedule {
            if rem < entry.time_interval_ns {
                return entry.gate_mask;
            }
            rem -= entry.time_interval_ns;
        }
        0
    }

    #[must_use]
    pub fn is_traffic_class_open(&self, pcp: u8, time_ns: u64) -> bool {
        if pcp > 7 {
            return false;
        }
        (self.active_gate_mask(time_ns) & (1u8 << pcp)) != 0
    }
}

/// Nanobits per whole bit (`1_000_000_000`).
pub const NANOBITS_PER_BIT: i128 = 1_000_000_000;

/// IEEE 802.1Qav Credit-Based Shaper (CBS) state machine (`credit` stored exact in **nanobits**).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreditBasedShaper {
    pub idle_slope_bps: u64,
    pub send_slope_bps: i128,
    pub hi_credit: i128,
    pub lo_credit: i128,
    pub credit: i128,
}

impl CreditBasedShaper {
    pub fn new(
        idle_slope_bps: u64,
        link_speed_bps: u64,
        hi_credit_nanobits: i128,
        lo_credit_nanobits: i128,
    ) -> DdsResult<Self> {
        if idle_slope_bps == 0
            || idle_slope_bps > link_speed_bps
            || hi_credit_nanobits < 0
            || lo_credit_nanobits > 0
        {
            return Err(ReturnCode::BadParameter);
        }
        let send_diff = (link_speed_bps - idle_slope_bps) as i128;
        Ok(Self {
            idle_slope_bps,
            send_slope_bps: -send_diff,
            hi_credit: hi_credit_nanobits,
            lo_credit: lo_credit_nanobits,
            credit: 0,
        })
    }

    #[must_use]
    pub const fn can_transmit(&self) -> bool {
        self.credit >= 0
    }

    #[must_use]
    pub const fn credit_bits(&self) -> i128 {
        self.credit / NANOBITS_PER_BIT
    }

    /// Advances exact nanobit credit over `dt_ns` nanoseconds per IEEE 802.1Q-2018 §8.6.8.2.
    pub fn step(&mut self, transmitting: bool, queue_non_empty: bool, dt_ns: u64) {
        if transmitting {
            let mag = self.send_slope_bps.unsigned_abs() * (dt_ns as u128);
            let sub = i128::try_from(mag).unwrap_or(i128::MAX);
            let next = self.credit.saturating_sub(sub);
            self.credit = next.clamp(self.lo_credit, self.hi_credit);
        } else if queue_non_empty {
            let mag = (self.idle_slope_bps as u128) * (dt_ns as u128);
            let add = i128::try_from(mag).unwrap_or(i128::MAX);
            let next = self.credit.saturating_add(add);
            self.credit = next.clamp(self.lo_credit, self.hi_credit);
        } else if self.credit > 0 {
            // IEEE 802.1Qav §8.6.8.2: positive credit resets to 0 when no frame awaits transmission
            self.credit = 0;
        } else if self.credit < 0 {
            // IEEE 802.1Qav §8.6.8.2: negative credit recovers toward 0 at idleSlope when idle
            let mag = (self.idle_slope_bps as u128) * (dt_ns as u128);
            let add = i128::try_from(mag).unwrap_or(i128::MAX);
            let next = self.credit.saturating_add(add);
            self.credit = next.clamp(self.lo_credit, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTHETIC_TSN_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- DDS-TSN Deployment Test -->
<dds xmlns="https://www.omg.org/spec/DDS-TSN">
  <node_library name="NetNodes">
    <node name="Node1">
      <hostname>h1</hostname>
      <ipv4_address>10.0.0.1</ipv4_address>
      <mac_address>02:00:00:00:00:01</mac_address>
    </node>
  </node_library>
  <deployment_library name="DepLib">
    <deployment name="Dep1">
      <configuration>
        <tsn>
          <tsn_talker name="T1" stream_name="S1" datawriter_ref="App::DW1">
            <traffic_specification>
              <periodicity><sec>0</sec><nanosec>2000000</nanosec></periodicity>
              <samples_per_period>1</samples_per_period>
              <max_bytes_per_sample>512</max_bytes_per_sample>
              <transmission_selection>CREDIT_BASED_SHAPER</transmission_selection>
              <time_aware>
                <earliest_transmit_offset>10000</earliest_transmit_offset>
                <latest_transmit_offset>500000</latest_transmit_offset>
                <jitter>5000</jitter>
              </time_aware>
            </traffic_specification>
            <network_requirements>
              <num_seamless_trees>2</num_seamless_trees>
              <max_latency>1000000</max_latency>
            </network_requirements>
          </tsn_talker>
          <tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1">
            <network_requirements>
              <num_seamless_trees>2</num_seamless_trees>
              <max_latency>1000000</max_latency>
            </network_requirements>
          </tsn_listener>
        </tsn>
      </configuration>
    </deployment>
  </deployment_library>
</dds>"#;

    #[test]
    fn xml_parser_synthetic_and_errors() {
        let cfg = TsnXmlParser::parse(SYNTHETIC_TSN_XML).unwrap();
        assert_eq!(cfg.nodes.len(), 1);
        assert_eq!(cfg.nodes[0].hostname, "h1");
        assert_eq!(cfg.endpoints.len(), 2);
        assert_eq!(cfg.endpoints[0].kind, TsnEndpointKind::Talker);
        assert!(cfg.endpoints[0].validate_strict().unwrap().is_some());
        assert_eq!(cfg.endpoints[1].validate_strict().unwrap(), None);
        assert_eq!(
            cfg.endpoints[0]
                .traffic_spec
                .unwrap()
                .transmission_selection,
            TransmissionSelectionAlgorithm::CreditBasedShaper
        );
        assert_eq!(cfg.endpoints[1].kind, TsnEndpointKind::Listener);
        assert_eq!(cfg.endpoints[1].num_seamless_trees, Some(2));

        assert_eq!(
            parse_tsa("0"),
            Ok(TransmissionSelectionAlgorithm::StrictPriority)
        );
        assert_eq!(
            parse_tsa("ENHANCED_TRANSMISSION_SELECTION"),
            Ok(TransmissionSelectionAlgorithm::EnhancedTransmissionSelection)
        );
        assert_eq!(
            parse_tsa("ATS_TRANSMISSION_SELECTION"),
            Ok(TransmissionSelectionAlgorithm::AtsTransmissionSelection)
        );
        assert_eq!(parse_tsa("42"), Err(ReturnCode::BadParameter));
        assert_eq!(
            parse_tsa("1"),
            Ok(TransmissionSelectionAlgorithm::CreditBasedShaper)
        );
        assert_eq!(parse_tsa("BAD"), Err(ReturnCode::BadParameter));

        for bad in [
            "",
            "<a>",
            "<a></b>",
            "<a x='unclosed/>",
            "<?unclosed",
            "<!--unclosed",
            "<dds><node_library/></dds>",
            "<dds><node_library name='L'><node name='N'/></node_library></dds>",
            "<dds><node_library name='L'><node name='N'><hostname>h</hostname><mac_address>bad</mac_address></node></node_library></dds>",
            "<dds><node_library name='L'><node name='N'><hostname>h</hostname><mac_address>00-11-22-33-44:zz</mac_address></node></node_library></dds>",
            &("<a>".repeat(40) + &"</a>".repeat(40)),
        ] {
            assert_eq!(TsnXmlParser::parse(bad), Err(ReturnCode::BadParameter));
        }
        assert!(
            TsnXmlParser::parse("<dds><deployment_library name='D'><deployment name='X'/></deployment_library></dds>")
                .unwrap()
                .endpoints
                .is_empty()
        );
    }

    #[test]
    fn tas_and_cbs_scheduling_math() {
        let tas = TimeAwareShaper::new(vec![
            GateControlEntry {
                gate_mask: 0b0010_0000, // TC 5 open
                time_interval_ns: 200_000,
            },
            GateControlEntry {
                gate_mask: 0b0000_0001, // TC 0 open
                time_interval_ns: 800_000,
            },
        ])
        .unwrap();
        assert_eq!(tas.cycle_time_ns, 1_000_000);
        assert!(tas.is_traffic_class_open(5, 100_000));
        assert!(!tas.is_traffic_class_open(0, 100_000));
        assert!(tas.is_traffic_class_open(0, 1_250_000));
        assert!(!tas.is_traffic_class_open(9, 0));

        assert_eq!(TimeAwareShaper::new(vec![]), Err(ReturnCode::BadParameter));
        assert_eq!(
            TimeAwareShaper::new(vec![GateControlEntry {
                gate_mask: 1,
                time_interval_ns: 0
            }]),
            Err(ReturnCode::BadParameter)
        );

        let mut cbs = CreditBasedShaper::new(
            100_000_000,
            1_000_000_000,
            100_000 * NANOBITS_PER_BIT,
            -100_000 * NANOBITS_PER_BIT,
        )
        .unwrap();
        assert!(cbs.can_transmit());
        cbs.step(true, true, 100_000);
        assert!(!cbs.can_transmit());
        assert_eq!(cbs.credit_bits(), -90_000);
        // Idle negative recovery moves credit toward 0 without overshooting
        cbs.step(false, false, 100_000);
        assert!(cbs.credit < 0 && cbs.credit > -90_000 * NANOBITS_PER_BIT);
        cbs.step(false, true, 1_000_000);
        assert!(cbs.can_transmit());
        cbs.step(false, false, 100);
        assert_eq!(cbs.credit, 0);

        // Sub-bit step at small dt_ns=50 makes exact nanobit progress; u64::MAX does not panic
        let mut cbs_small =
            CreditBasedShaper::new(u64::MAX / 2, u64::MAX, 1_000_000, -1_000_000).unwrap();
        cbs_small.step(false, true, 1);
        assert!(cbs_small.credit > 0);
        cbs_small.step(false, false, 0); // positive -> 0
        assert_eq!(cbs_small.credit, 0);
        cbs_small.step(true, true, u64::MAX);
        assert_eq!(cbs_small.credit, -1_000_000);

        assert_eq!(
            CreditBasedShaper::new(2_000, 1_000, 100, -100),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(tas.base_time_ns(), 0);
        assert_eq!(tas.schedule().len(), 2);
        let tas_base = TimeAwareShaper::with_base_time(tas.schedule().to_vec(), 500).unwrap();
        assert_eq!(tas_base.active_gate_mask(100), 0);
        assert_eq!(tas_base.active_gate_mask(500), 0b0010_0000);
        assert_eq!(tas_base.cycle_time_ns(), 1_000_000);
        assert!(!is_valid_mac("AA.AA.AA.AA.AA.AA"));
        assert!(!is_valid_mac("ZZ:AA:AA:AA:AA:AA"));
    }

    #[cfg(not(miri))]
    #[test]
    fn validates_tsn_deployment_offset_boundary_spec_009() {
        let synthetic_spec_009 = r#"<dds>
          <node_library name="L">
            <node name="Host_3"><hostname>Host3</hostname></node>
            <node name="Host_4"><hostname>Host3</hostname></node>
          </node_library>
          <deployment_library name="D"><deployment name="X"><configuration><tsn>
            <tsn_talker name="T1" stream_name="S1" datawriter_ref="App::W1">
              <traffic_specification><periodicity><sec>0</sec><nanosec>2000000</nanosec></periodicity>
              <time_aware><latest_transmit_offset>2000000</latest_transmit_offset></time_aware>
              </traffic_specification></tsn_talker>
          </tsn></configuration></deployment></deployment_library></dds>"#;
        let cfg = TsnXmlParser::parse(synthetic_spec_009).unwrap();
        assert_eq!(cfg.nodes.len(), 2);
        // SPEC-009: latest_transmit_offset == periodicity (2000000 ns) fails strict IEEE 802.1Qcc check
        assert_eq!(
            cfg.endpoints[0].validate_strict(),
            Err(ReturnCode::InconsistentPolicy)
        );
    }

    #[test]
    fn minimal_xml_talker_listener_and_cbs_clamping() {
        let xml = r#"<dds>
          <deployment_library name="D">
            <deployment name="Dep">
              <configuration><tsn>
                <tsn_talker name="T" stream_name="S" datawriter_ref="W" />
                <tsn_listener name="L" stream_name="S" datareader_ref="R" />
              </tsn></configuration>
            </deployment>
            <deployment name="NoCfg" />
          </deployment_library>
        </dds>"#;
        let cfg = TsnXmlParser::parse(xml).unwrap();
        assert_eq!(cfg.endpoints.len(), 2);
        assert!(cfg.endpoints[0].traffic_spec.is_none());

        let mut cbs = CreditBasedShaper::new(
            100_000_000,
            1_000_000_000,
            50 * NANOBITS_PER_BIT,
            -50 * NANOBITS_PER_BIT,
        )
        .unwrap();
        cbs.step(true, true, 1_000_000_000);
        assert_eq!(cbs.credit_bits(), -50);
        cbs.step(false, true, 1_000_000_000);
        assert_eq!(cbs.credit_bits(), 50);

        for bad_num_xml in [
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>x</sec></periodicity></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec><nanosec>x</nanosec></periodicity></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec></periodicity><samples_per_period>x</samples_per_period></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec></periodicity><time_aware><jitter>x</jitter></time_aware></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
        ] {
            assert_eq!(
                TsnXmlParser::parse(bad_num_xml),
                Err(ReturnCode::BadParameter)
            );
        }
        for bad_more in [
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec></periodicity><max_bytes_per_sample>x</max_bytes_per_sample></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec></periodicity><time_aware><earliest_transmit_offset>x</earliest_transmit_offset></time_aware></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec></periodicity><time_aware><latest_transmit_offset>x</latest_transmit_offset></time_aware></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#,
            "<><a/>",
            "<a b=",
            "<a b=1/>",
            "<a>text",
        ] {
            assert_eq!(TsnXmlParser::parse(bad_more), Err(ReturnCode::BadParameter));
        }

        let no_ta = r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_talker name="T" stream_name="S" datawriter_ref="W"><traffic_specification><periodicity><sec>1</sec><nanosec>0</nanosec></periodicity></traffic_specification></tsn_talker></tsn></configuration></deployment></deployment_library></dds>"#;
        let cfg_nt = TsnXmlParser::parse(no_ta).unwrap();
        assert!(
            cfg_nt.endpoints[0]
                .traffic_spec
                .unwrap()
                .time_aware
                .is_none()
        );
        let ws_close = TsnXmlParser::parse("<dds ></dds >");
        assert!(ws_close.is_ok());

        // Defensive TAS cycle edge branches
        let zero_tas = TimeAwareShaper {
            cycle_time_ns: 0,
            base_time_ns: 0,
            schedule: vec![],
        };
        assert_eq!(zero_tas.active_gate_mask(10), 0);
        let bad_tas = TimeAwareShaper {
            cycle_time_ns: 100,
            base_time_ns: 0,
            schedule: vec![GateControlEntry {
                gate_mask: 1,
                time_interval_ns: 10,
            }],
        };
        assert_eq!(bad_tas.active_gate_mask(50), 0);
        assert_eq!(
            TsnXmlParser::parse(
                r#"<dds><node_library name="N"><node name="X"></node></node_library></dds>"#
            ),
            Err(ReturnCode::BadParameter)
        );

        // Adversarial XML edge cases: trailing junk, invalid comments/attrs, entities, limits, net_reqs
        for bad_xml in [
            "<dds/>trailing",
            "<!---> <dds/>",
            "<a =1/>",
            "<a b/>",
            "<a b='1'c='2'/>",
            "<a></a junk>",
            r#"<dds><node_library name="N"><node name="X"><hostname>h</hostname><mac_address>bad</mac_address></node></node_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_listener name="L" stream_name="S" datareader_ref="R"><network_requirements><num_seamless_trees>bad</num_seamless_trees></network_requirements></tsn_listener></tsn></configuration></deployment></deployment_library></dds>"#,
            r#"<dds><deployment_library name="D"><deployment name="P"><configuration><tsn><tsn_listener name="L" stream_name="S" datareader_ref="R"><network_requirements><max_latency>-1</max_latency></network_requirements></tsn_listener></tsn></configuration></deployment></deployment_library></dds>"#,
        ] {
            assert_eq!(TsnXmlParser::parse(bad_xml), Err(ReturnCode::BadParameter));
        }
        assert_eq!(
            TsnXmlParser::parse(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(ReturnCode::OutOfResources)
        );
        let many_nodes = format!("<r>{}</r>", "<a/>".repeat(MAX_XML_NODES));
        assert_eq!(
            TsnXmlParser::parse(&many_nodes),
            Err(ReturnCode::OutOfResources)
        );
        let many_attrs = format!(
            "<r {}/>",
            (0..=MAX_XML_ATTRS)
                .map(|i| format!("a{i}=\"1\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(
            TsnXmlParser::parse(&many_attrs),
            Err(ReturnCode::OutOfResources)
        );
        let zero_trees = TsnEndpointConfig {
            kind: TsnEndpointKind::Listener,
            name: "L".into(),
            stream_name: "S".into(),
            entity_ref: "R".into(),
            traffic_spec: None,
            max_latency_ns: None,
            num_seamless_trees: Some(0),
        };
        assert_eq!(
            zero_trees.validate_strict(),
            Err(ReturnCode::InconsistentPolicy)
        );
        let ent_xml = r#"<dds><node_library name="N"><node name="X&amp;1"><hostname>h&lt;1&gt;</hostname><ipv6_address>::1</ipv6_address></node></node_library></dds>"#;
        let ent_cfg = TsnXmlParser::parse(ent_xml).unwrap();
        assert_eq!(ent_cfg.nodes[0].name, "X&1");
        assert_eq!(ent_cfg.nodes[0].hostname, "h<1>");
        assert_eq!(ent_cfg.nodes[0].ipv6_address.as_deref(), Some("::1"));
    }
}
