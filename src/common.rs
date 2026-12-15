//! Shared limits, attribute conversion, and batch splitting.

use pandion_core::PandionError;
use pandion_core::schema::{Attr, AttrKind, CanonicalBatch};
use serde_json::{Map, Value};

use crate::proto;

/// Input wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireFormat {
    Protobuf,
    Json,
}

/// Hard limits applied by the pure parsers before/while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum accepted input payload size in bytes.
    pub max_input_bytes: usize,
    /// Maximum records per emitted canonical batch.
    pub max_records_per_batch: usize,
    /// Approximate byte budget per emitted batch.
    pub max_batch_bytes: usize,
    /// Maximum attributes on one record/resource/scope/datapoint.
    pub max_attributes_per_record: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_records_per_batch: 10_000,
            max_batch_bytes: 4 * 1024 * 1024,
            max_attributes_per_record: 1024,
        }
    }
}

pub(crate) fn check_input(bytes: &[u8], limits: &ParseLimits) -> Result<(), PandionError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(PandionError::limit("otlp.input_too_large"));
    }
    Ok(())
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn any_value_json(value: &proto::AnyValue) -> Value {
    let (kind, text) = any_value_parts(value);
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String(kind.as_str().to_owned()));
    map.insert("value".to_owned(), Value::String(text));
    Value::Object(map)
}

fn array_json(array: &proto::ArrayValue) -> String {
    let values: Vec<Value> = array.values.iter().map(any_value_json).collect();
    Value::Array(values).to_string()
}

fn kvlist_json(list: &proto::KeyValueList) -> String {
    let mut map = Map::new();
    for kv in &list.values {
        let value = match &kv.value {
            Some(value) => any_value_json(value),
            None => Value::Null,
        };
        map.insert(kv.key.clone(), value);
    }
    Value::Object(map).to_string()
}

/// Convert a protocol AnyValue into canonical `(kind, text)` parts.
pub(crate) fn any_value_parts(value: &proto::AnyValue) -> (AttrKind, String) {
    match &value.value {
        None => (AttrKind::String, String::new()),
        Some(proto::AnyValueValue::StringValue(text)) => (AttrKind::String, text.clone()),
        Some(proto::AnyValueValue::BoolValue(flag)) => (AttrKind::Bool, flag.to_string()),
        Some(proto::AnyValueValue::IntValue(number)) => (AttrKind::Int, number.to_string()),
        Some(proto::AnyValueValue::DoubleValue(number)) => (AttrKind::Double, number.to_string()),
        Some(proto::AnyValueValue::BytesValue(bytes)) => {
            (AttrKind::Bytes, format!("hex:{}", to_hex(bytes)))
        }
        Some(proto::AnyValueValue::ArrayValue(array)) => (AttrKind::Array, array_json(array)),
        Some(proto::AnyValueValue::KvListValue(list)) => (AttrKind::KvList, kvlist_json(list)),
    }
}

pub(crate) fn attributes(
    kvs: &[proto::KeyValue],
    limits: &ParseLimits,
) -> Result<Vec<Attr>, PandionError> {
    if kvs.len() > limits.max_attributes_per_record {
        return Err(PandionError::limit("otlp.attribute_limit"));
    }
    let mut attrs = Vec::with_capacity(kvs.len());
    for kv in kvs {
        let (kind, text) = match &kv.value {
            Some(value) => any_value_parts(value),
            None => (AttrKind::String, String::new()),
        };
        attrs.push(Attr {
            key: kv.key.clone(),
            kind,
            value: text,
        });
    }
    Ok(attrs)
}

pub(crate) fn service_name(attrs: &[Attr]) -> String {
    attrs
        .iter()
        .find(|attr| attr.key == "service.name")
        .map_or_else(|| "unknown_service".to_owned(), |attr| attr.value.clone())
}

pub(crate) fn attr_bytes(attr: &Attr) -> usize {
    attr.key.len() + attr.value.len() + 8
}

pub(crate) fn attrs_bytes(attrs: &[Attr]) -> usize {
    attrs.iter().map(attr_bytes).sum()
}

/// Split rows into batches by count and approximate bytes, then build each one.
pub(crate) fn split_batches<T>(
    rows: &[T],
    limits: &ParseLimits,
    estimate: impl Fn(&T) -> usize,
    build: impl Fn(&[T]) -> Result<CanonicalBatch, arrow_schema::ArrowError>,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let max_records = limits.max_records_per_batch.max(1);
    let max_bytes = limits.max_batch_bytes.max(1);
    let mut batches = Vec::new();
    let mut start = 0;
    let mut bytes = 0;
    while start < rows.len() {
        let mut end = start;
        while end < rows.len() && end - start < max_records {
            let row_bytes = estimate(&rows[end]);
            if end > start && bytes + row_bytes > max_bytes {
                break;
            }
            bytes += row_bytes;
            end += 1;
        }
        let batch =
            build(&rows[start..end]).map_err(|_| PandionError::internal("otlp.arrow_build"))?;
        batches.push(batch);
        start = end;
        bytes = 0;
    }
    Ok(batches)
}
