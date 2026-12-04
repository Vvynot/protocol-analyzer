//! Versioned, bounded representation of filter logic; no packet IDs or time ranges.
use super::*;
use protocol_analyzer_core::TransportProtocol;
use serde_json::{json, Value};

const MAX_GROUPS: usize = 64;
const MAX_ROWS: usize = 256;
const MAX_CONDITIONS: usize = 1024;

fn bad() -> String {
    "Invalid or unsupported filter data".into()
}
fn direction(d: AddressDirection) -> &'static str {
    match d {
        AddressDirection::Source => "source",
        AddressDirection::Destination => "destination",
        AddressDirection::Either => "either",
    }
}
fn read_direction(v: &Value) -> Result<AddressDirection, String> {
    match v.as_str() {
        Some("source") => Ok(AddressDirection::Source),
        Some("destination") => Ok(AddressDirection::Destination),
        Some("either") => Ok(AddressDirection::Either),
        _ => Err(bad()),
    }
}
fn text(v: &Value) -> Result<&str, String> {
    v.as_str().filter(|s| s.len() <= 4096).ok_or_else(bad)
}
fn num<T: TryFrom<u64>>(v: &Value) -> Result<T, String> {
    v.as_u64().and_then(|n| T::try_from(n).ok()).ok_or_else(bad)
}
fn array(v: &Value, n: usize) -> Result<&[Value], String> {
    v.as_array()
        .filter(|a| a.len() == n)
        .map(Vec::as_slice)
        .ok_or_else(bad)
}
fn addr(a: &Address) -> String {
    match a {
        Address::Ip(ip) => ip.to_string(),
        Address::Mac(mac) => mac
            .iter()
            .map(|n| format!("{n:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}
fn predicate(p: &FilterPredicate) -> Value {
    match p {
        FilterPredicate::TransportFlow(k) => json!([
            "flow",
            k.section,
            k.interface,
            k.protocol.label(),
            k.a.to_string(),
            k.b.to_string()
        ]),
        FilterPredicate::Application(k) => match k {
            None => json!(["application", null]),
            Some(k) => json!(["application", [k.effective, k.pid, k.name]]),
        },
        FilterPredicate::Interface { section, interface } => {
            json!(["interface", section, interface])
        }
        FilterPredicate::LinkType(v) => json!(["linktype", v]),
        FilterPredicate::Truncated(v) => json!(["truncated", v]),
        FilterPredicate::Protocol(v) => json!(["protocol", v]),
        FilterPredicate::Icmpv4(v) => json!(["icmp", v.type_number()]),
        FilterPredicate::Address {
            direction: d,
            matcher,
        } => match matcher {
            AddressMatcher::Exact(a) => json!(["address", direction(*d), "exact", addr(a)]),
            AddressMatcher::Cidr { network, prefix } => json!([
                "address",
                direction(*d),
                "cidr",
                network.to_string(),
                prefix
            ]),
        },
        FilterPredicate::Port {
            direction: d,
            range,
        } => json!(["port", direction(*d), range.start(), range.end()]),
        FilterPredicate::CapturedLength(r) => json!(["length", r.start(), r.end()]),
        FilterPredicate::ProcessName(v) => json!(["name", v]),
        FilterPredicate::ProcessId(v) => json!(["pid", v]),
        FilterPredicate::Direction(v) => json!([
            "direction",
            match v {
                PacketDirection::Inbound => "in",
                PacketDirection::Outbound => "out",
            }
        ]),
        FilterPredicate::TextContains(v) => json!(["text", v]),
        FilterPredicate::Unknown(v) => match v {
            UnknownField::Protocol => json!(["unknown", "protocol"]),
            UnknownField::Icmpv4 => json!(["unknown", "icmp"]),
            UnknownField::Address { direction: d, kind } => json!([
                "unknown-address",
                direction(*d),
                match kind {
                    AddressKind::Ip => "ip",
                    AddressKind::Mac => "mac",
                }
            ]),
            UnknownField::Port(d) => json!(["unknown-port", direction(*d)]),
            UnknownField::ProcessName => json!(["unknown", "name"]),
            UnknownField::ProcessId => json!(["unknown", "pid"]),
            UnknownField::Direction => json!(["unknown", "direction"]),
        },
    }
}
fn read_predicate(v: &Value) -> Result<FilterPredicate, String> {
    let a = v.as_array().ok_or_else(bad)?;
    let tag = a.first().and_then(Value::as_str).ok_or_else(bad)?;
    Ok(match tag {
        "flow" => {
            let a = array(v, 6)?;
            FilterPredicate::TransportFlow(TransportFlowKey {
                section: num(&a[1])?,
                interface: num(&a[2])?,
                protocol: match text(&a[3])? {
                    "TCP" => TransportProtocol::Tcp,
                    "UDP" => TransportProtocol::Udp,
                    _ => return Err(bad()),
                },
                a: text(&a[4])?.parse().map_err(|_| bad())?,
                b: text(&a[5])?.parse().map_err(|_| bad())?,
            })
        }
        "application" => {
            let a = array(v, 2)?;
            FilterPredicate::Application(if a[1].is_null() {
                None
            } else {
                let k = array(&a[1], 3)?;
                Some(AppKey {
                    effective: k[0].as_bool().ok_or_else(bad)?,
                    pid: if k[1].is_null() {
                        None
                    } else {
                        Some(i32::try_from(k[1].as_i64().ok_or_else(bad)?).map_err(|_| bad())?)
                    },
                    name: if k[2].is_null() {
                        None
                    } else {
                        Some(text(&k[2])?.to_owned())
                    },
                })
            })
        }
        "interface" => {
            let a = array(v, 3)?;
            FilterPredicate::Interface {
                section: num(&a[1])?,
                interface: num(&a[2])?,
            }
        }
        "linktype" => {
            let a = array(v, 2)?;
            FilterPredicate::LinkType(num(&a[1])?)
        }
        "truncated" => {
            let a = array(v, 2)?;
            FilterPredicate::Truncated(a[1].as_bool().ok_or_else(bad)?)
        }
        "protocol" => {
            let a = array(v, 2)?;
            FilterPredicate::Protocol(text(&a[1])?.into())
        }
        "icmp" => {
            let a = array(v, 2)?;
            FilterPredicate::Icmpv4(Icmpv4Kind::from_type_number(num(&a[1])?))
        }
        "address" => {
            if a.len() != 4 && a.len() != 5 {
                return Err(bad());
            }
            let matcher = match text(&a[2])? {
                "exact" if a.len() == 4 => {
                    AddressMatcher::Exact(text(&a[3])?.parse().map_err(|_| bad())?)
                }
                "cidr" if a.len() == 5 => AddressMatcher::Cidr {
                    network: text(&a[3])?.parse().map_err(|_| bad())?,
                    prefix: num(&a[4])?,
                },
                _ => return Err(bad()),
            };
            FilterPredicate::Address {
                direction: read_direction(&a[1])?,
                matcher,
            }
        }
        "port" => {
            let a = array(v, 4)?;
            FilterPredicate::Port {
                direction: read_direction(&a[1])?,
                range: num(&a[2])?..=num(&a[3])?,
            }
        }
        "length" => {
            let a = array(v, 3)?;
            FilterPredicate::CapturedLength(num(&a[1])?..=num(&a[2])?)
        }
        "name" => {
            let a = array(v, 2)?;
            FilterPredicate::ProcessName(text(&a[1])?.into())
        }
        "pid" => {
            let a = array(v, 2)?;
            FilterPredicate::ProcessId(
                i32::try_from(a[1].as_i64().ok_or_else(bad)?).map_err(|_| bad())?,
            )
        }
        "direction" => {
            let a = array(v, 2)?;
            FilterPredicate::Direction(match text(&a[1])? {
                "in" => PacketDirection::Inbound,
                "out" => PacketDirection::Outbound,
                _ => return Err(bad()),
            })
        }
        "text" => {
            let a = array(v, 2)?;
            FilterPredicate::TextContains(text(&a[1])?.into())
        }
        "unknown" => {
            let a = array(v, 2)?;
            FilterPredicate::Unknown(match text(&a[1])? {
                "protocol" => UnknownField::Protocol,
                "icmp" => UnknownField::Icmpv4,
                "name" => UnknownField::ProcessName,
                "pid" => UnknownField::ProcessId,
                "direction" => UnknownField::Direction,
                _ => return Err(bad()),
            })
        }
        "unknown-address" => {
            let a = array(v, 3)?;
            FilterPredicate::Unknown(UnknownField::Address {
                direction: read_direction(&a[1])?,
                kind: match text(&a[2])? {
                    "ip" => AddressKind::Ip,
                    "mac" => AddressKind::Mac,
                    _ => return Err(bad()),
                },
            })
        }
        "unknown-port" => {
            let a = array(v, 2)?;
            FilterPredicate::Unknown(UnknownField::Port(read_direction(&a[1])?))
        }
        _ => return Err(bad()),
    })
}

/// Encode independent intersected groups, retaining their OR rows and AND conditions.
pub fn encode(set: &PacketFilterSet) -> Value {
    let groups: Vec<Value> = set
        .groups()
        .filter(|g| !g.is_empty())
        .map(|g| {
            Value::Array(
                g.into_iter()
                    .map(|row| {
                        Value::Array(
                            row.into_iter()
                                .map(|c| {
                                    json!([
                                        c.relation == FilterRelation::Is,
                                        predicate(&c.predicate)
                                    ])
                                })
                                .collect(),
                        )
                    })
                    .collect(),
            )
        })
        .collect();
    json!({"version":1,"groups":groups})
}
pub fn decode(value: &Value) -> Result<PacketFilterSet, String> {
    let obj = value.as_object().filter(|o| o.len() == 2).ok_or_else(bad)?;
    if obj.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(bad());
    }
    let groups = obj
        .get("groups")
        .and_then(Value::as_array)
        .filter(|g| g.len() <= MAX_GROUPS)
        .ok_or_else(bad)?;
    let mut total_rows = 0;
    let mut total_conditions = 0;
    let mut result = PacketFilterSet::default();
    for group in groups {
        let rows = group.as_array().filter(|r| !r.is_empty()).ok_or_else(bad)?;
        total_rows += rows.len();
        if total_rows > MAX_ROWS {
            return Err(bad());
        }
        let mut decoded = Vec::new();
        for row in rows {
            let conditions = row.as_array().filter(|r| !r.is_empty()).ok_or_else(bad)?;
            total_conditions += conditions.len();
            if total_conditions > MAX_CONDITIONS {
                return Err(bad());
            }
            let mut out = Vec::new();
            for condition in conditions {
                let c = array(condition, 2)?;
                out.push(FilterCondition {
                    relation: if c[0].as_bool().ok_or_else(bad)? {
                        FilterRelation::Is
                    } else {
                        FilterRelation::IsNot
                    },
                    predicate: read_predicate(&c[1])?,
                });
            }
            decoded.push(out);
        }
        result = result.intersect(&PacketFilterSet::from_rows(decoded)?);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn intersections_and_or_rows_roundtrip_without_distribution() {
        let cond = |p| FilterCondition {
            relation: FilterRelation::Is,
            predicate: p,
        };
        let a = PacketFilterSet::from_rows(vec![
            vec![cond(FilterPredicate::Protocol("TCP".into()))],
            vec![cond(FilterPredicate::Protocol("UDP".into()))],
        ])
        .unwrap();
        let b = PacketFilterSet::from_rows(vec![
            vec![
                cond(FilterPredicate::Truncated(true)),
                cond(FilterPredicate::LinkType(1)),
            ],
            vec![cond(FilterPredicate::Application(Some(AppKey {
                effective: true,
                pid: Some(9),
                name: Some("example".into()),
            })))],
        ])
        .unwrap();
        let combined = a.intersect(&b);
        assert_eq!(decode(&encode(&combined)).unwrap(), combined);
        assert!(decode(&json!({"version":2,"groups":[]})).is_err());
        assert!(decode(&json!({"version":1,"groups":[[[[true,["length",20,10]]]]]})).is_err());
    }
}
