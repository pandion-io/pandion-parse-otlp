//! OTLP/JSON decoding into canonical rows and batches.

use base64::Engine as _;
use pandion_core::PandionError;
use pandion_core::schema::{
    Attr, CanonicalBatch, LogRow, MetricRow, TraceRow, logs_batch, metrics_batch, traces_batch,
};
use serde_json::Value;

use crate::common::{
    ParseLimits, any_value_parts, attrs_bytes, check_input, service_name, split_batches,
};
use crate::proto;

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get(key)
}

fn str_field(value: &Value, key: &str) -> String {
    get(value, key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn u64_of(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().map(|v| v as u64)),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn i64_of(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().map(|v| v as i64)),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn f64_of(value: Option<&Value>) -> Option<f64> {
    match value? {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn u64_field(value: &Value, key: &str) -> u64 {
    u64_of(get(value, key)).unwrap_or(0)
}

fn bool_field(value: &Value, key: &str) -> Option<bool> {
    get(value, key).and_then(Value::as_bool)
}

fn enum_field(value: &Value, key: &str, names: &[&str]) -> i32 {
    match get(value, key) {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0) as i32,
        Some(Value::String(text)) => text
            .parse()
            .ok()
            .or_else(|| {
                names
                    .iter()
                    .position(|name| *name == text)
                    .map(|v| v as i32)
            })
            .unwrap_or(0),
        _ => 0,
    }
}

const SPAN_KINDS: &[&str] = &[
    "SPAN_KIND_UNSPECIFIED",
    "SPAN_KIND_INTERNAL",
    "SPAN_KIND_SERVER",
    "SPAN_KIND_CLIENT",
    "SPAN_KIND_PRODUCER",
    "SPAN_KIND_CONSUMER",
];

const STATUS_CODES: &[&str] = &["STATUS_CODE_UNSET", "STATUS_CODE_OK", "STATUS_CODE_ERROR"];

const TEMPORALITIES: &[&str] = &[
    "AGGREGATION_TEMPORALITY_UNSPECIFIED",
    "AGGREGATION_TEMPORALITY_DELTA",
    "AGGREGATION_TEMPORALITY_CUMULATIVE",
];

const SEVERITIES: &[&str] = &[
    "SEVERITY_NUMBER_UNSPECIFIED",
    "SEVERITY_NUMBER_TRACE",
    "SEVERITY_NUMBER_TRACE2",
    "SEVERITY_NUMBER_TRACE3",
    "SEVERITY_NUMBER_TRACE4",
    "SEVERITY_NUMBER_DEBUG",
    "SEVERITY_NUMBER_DEBUG2",
    "SEVERITY_NUMBER_DEBUG3",
    "SEVERITY_NUMBER_DEBUG4",
    "SEVERITY_NUMBER_INFO",
    "SEVERITY_NUMBER_INFO2",
    "SEVERITY_NUMBER_INFO3",
    "SEVERITY_NUMBER_INFO4",
    "SEVERITY_NUMBER_WARN",
    "SEVERITY_NUMBER_WARN2",
    "SEVERITY_NUMBER_WARN3",
    "SEVERITY_NUMBER_WARN4",
    "SEVERITY_NUMBER_ERROR",
    "SEVERITY_NUMBER_ERROR2",
    "SEVERITY_NUMBER_ERROR3",
    "SEVERITY_NUMBER_ERROR4",
    "SEVERITY_NUMBER_FATAL",
    "SEVERITY_NUMBER_FATAL2",
    "SEVERITY_NUMBER_FATAL3",
    "SEVERITY_NUMBER_FATAL4",
];

fn hex_bytes(text: &str) -> Result<Vec<u8>, PandionError> {
    if !text.len().is_multiple_of(2) {
        return Err(PandionError::parse("otlp.hex", 0));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or(PandionError::parse("otlp.hex", 0))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or(PandionError::parse("otlp.hex", 0))?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

fn id16_of(text: &str) -> Result<[u8; 16], PandionError> {
    hex_bytes(text)?
        .try_into()
        .map_err(|_| PandionError::parse("otlp.trace_id", 0))
}

fn id8_of(text: &str) -> Result<[u8; 8], PandionError> {
    hex_bytes(text)?
        .try_into()
        .map_err(|_| PandionError::parse("otlp.span_id", 0))
}

fn opt_id16_of(value: &Value, key: &str) -> Result<Option<[u8; 16]>, PandionError> {
    let text = str_field(value, key);
    if text.is_empty() {
        Ok(None)
    } else {
        id16_of(&text).map(Some)
    }
}

fn opt_id8_of(value: &Value, key: &str) -> Result<Option<[u8; 8]>, PandionError> {
    let text = str_field(value, key);
    if text.is_empty() {
        Ok(None)
    } else {
        id8_of(&text).map(Some)
    }
}

fn any_value_from_json(value: &Value) -> proto::AnyValue {
    use proto::AnyValueValue as V;
    let Some(object) = value.as_object() else {
        // Bare JSON scalar: accept as string/int/double/bool.
        let value = match value {
            Value::String(text) => Some(V::StringValue(text.clone())),
            Value::Bool(flag) => Some(V::BoolValue(*flag)),
            Value::Number(number) => {
                if let Some(int) = number.as_i64() {
                    Some(V::IntValue(int))
                } else {
                    number.as_f64().map(V::DoubleValue)
                }
            }
            _ => None,
        };
        return proto::AnyValue { value };
    };
    let inner = if let Some(text) = object.get("stringValue").and_then(Value::as_str) {
        Some(V::StringValue(text.to_owned()))
    } else if let Some(flag) = object.get("boolValue").and_then(Value::as_bool) {
        Some(V::BoolValue(flag))
    } else if let Some(int) = i64_of(object.get("intValue")) {
        Some(V::IntValue(int))
    } else if let Some(number) = f64_of(object.get("doubleValue")) {
        Some(V::DoubleValue(number))
    } else if let Some(array) = object.get("arrayValue") {
        let values = array
            .get("values")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(any_value_from_json).collect())
            .unwrap_or_default();
        Some(V::ArrayValue(proto::ArrayValue { values }))
    } else if let Some(list) = object.get("kvlistValue") {
        let values = list
            .get("values")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| proto::KeyValue {
                        key: str_field(item, "key"),
                        value: get(item, "value").map(any_value_from_json),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(V::KvListValue(proto::KeyValueList { values }))
    } else if let Some(bytes) = object.get("bytesValue").and_then(Value::as_str) {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(bytes)
            .unwrap_or_default();
        Some(V::BytesValue(decoded))
    } else {
        None
    };
    proto::AnyValue { value: inner }
}

fn attributes_json(value: Option<&Value>, limits: &ParseLimits) -> Result<Vec<Attr>, PandionError> {
    let Some(Value::Array(items)) = value else {
        return Ok(Vec::new());
    };
    if items.len() > limits.max_attributes_per_record {
        return Err(PandionError::limit("otlp.attribute_limit"));
    }
    let mut attrs = Vec::with_capacity(items.len());
    for item in items {
        let key = str_field(item, "key");
        let (kind, text) = match get(item, "value") {
            Some(value) => any_value_parts(&any_value_from_json(value)),
            None => (pandion_core::schema::AttrKind::String, String::new()),
        };
        attrs.push(Attr {
            key,
            kind,
            value: text,
        });
    }
    Ok(attrs)
}

fn resource_parts_json(
    value: &Value,
    limits: &ParseLimits,
) -> Result<(String, Vec<Attr>), PandionError> {
    let attrs = match get(value, "resource") {
        Some(resource) => attributes_json(get(resource, "attributes"), limits)?,
        None => Vec::new(),
    };
    let service = service_name(&attrs);
    Ok((service, attrs))
}

fn scope_parts_json(
    scope: Option<&Value>,
    limits: &ParseLimits,
) -> Result<(String, String, Vec<Attr>), PandionError> {
    let Some(scope) = scope else {
        return Ok((String::new(), String::new(), Vec::new()));
    };
    Ok((
        str_field(scope, "name"),
        str_field(scope, "version"),
        attributes_json(get(scope, "attributes"), limits)?,
    ))
}

fn array_of<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    get(value, key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn parse_value_json(value: &Value) -> (String, String) {
    let (kind, text) = any_value_parts(&any_value_from_json(value));
    (kind.as_str().to_owned(), text)
}

fn trace_row_bytes(row: &TraceRow) -> usize {
    64 + row.name.len()
        + row.trace_state.len()
        + row.status_message.len()
        + row.service_name.len()
        + row.scope_name.len()
        + row.scope_version.len()
        + attrs_bytes(&row.resource_attrs)
        + attrs_bytes(&row.scope_attrs)
        + attrs_bytes(&row.attrs)
}

/// Parse an OTLP/JSON `ExportTraceServiceRequest`.
pub fn parse_traces(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| PandionError::parse("otlp.json", 0))?;
    let mut rows = Vec::new();
    for resource_spans in array_of(&root, "resourceSpans") {
        let (service, resource_attrs) = resource_parts_json(resource_spans, limits)?;
        for scope_spans in array_of(resource_spans, "scopeSpans") {
            let (scope_name, scope_version, scope_attrs) =
                scope_parts_json(get(scope_spans, "scope"), limits)?;
            for span in array_of(scope_spans, "spans") {
                let status = get(span, "status");
                rows.push(TraceRow {
                    trace_id: id16_of(&str_field(span, "traceId"))?,
                    span_id: id8_of(&str_field(span, "spanId"))?,
                    parent_span_id: opt_id8_of(span, "parentSpanId")?,
                    trace_state: str_field(span, "traceState"),
                    name: str_field(span, "name"),
                    kind: enum_field(span, "kind", SPAN_KINDS),
                    start_time_unix_nano: u64_field(span, "startTimeUnixNano"),
                    end_time_unix_nano: u64_field(span, "endTimeUnixNano"),
                    status_code: status.map_or(0, |s| enum_field(s, "code", STATUS_CODES)),
                    status_message: status.map_or_else(String::new, |s| str_field(s, "message")),
                    service_name: service.clone(),
                    resource_attrs: resource_attrs.clone(),
                    scope_name: scope_name.clone(),
                    scope_version: scope_version.clone(),
                    scope_attrs: scope_attrs.clone(),
                    attrs: attributes_json(get(span, "attributes"), limits)?,
                });
            }
        }
    }
    split_batches(&rows, limits, trace_row_bytes, traces_batch)
}

fn log_row_bytes(row: &LogRow) -> usize {
    64 + row.severity_text.len()
        + row.body_type.len()
        + row.body_value.len()
        + row.service_name.len()
        + row.scope_name.len()
        + row.scope_version.len()
        + row.event_name.len()
        + attrs_bytes(&row.resource_attrs)
        + attrs_bytes(&row.scope_attrs)
        + attrs_bytes(&row.attrs)
}

/// Parse an OTLP/JSON `ExportLogsServiceRequest`.
pub fn parse_logs(bytes: &[u8], limits: &ParseLimits) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| PandionError::parse("otlp.json", 0))?;
    let mut rows = Vec::new();
    for resource_logs in array_of(&root, "resourceLogs") {
        let (service, resource_attrs) = resource_parts_json(resource_logs, limits)?;
        for scope_logs in array_of(resource_logs, "scopeLogs") {
            let (scope_name, scope_version, scope_attrs) =
                scope_parts_json(get(scope_logs, "scope"), limits)?;
            for record in array_of(scope_logs, "logRecords") {
                let (body_type, body_value) = match get(record, "body") {
                    Some(body) => parse_value_json(body),
                    None => (String::new(), String::new()),
                };
                rows.push(LogRow {
                    time_unix_nano: u64_field(record, "timeUnixNano"),
                    observed_time_unix_nano: u64_field(record, "observedTimeUnixNano"),
                    severity_number: enum_field(record, "severityNumber", SEVERITIES),
                    severity_text: str_field(record, "severityText"),
                    body_type,
                    body_value,
                    service_name: service.clone(),
                    resource_attrs: resource_attrs.clone(),
                    scope_name: scope_name.clone(),
                    scope_version: scope_version.clone(),
                    scope_attrs: scope_attrs.clone(),
                    attrs: attributes_json(get(record, "attributes"), limits)?,
                    trace_id: opt_id16_of(record, "traceId")?,
                    span_id: opt_id8_of(record, "spanId")?,
                    flags: u64_field(record, "flags") as u32,
                    event_name: str_field(record, "eventName"),
                });
            }
        }
    }
    split_batches(&rows, limits, log_row_bytes, logs_batch)
}

fn metric_row_bytes(row: &MetricRow) -> usize {
    96 + row.name.len()
        + row.description.len()
        + row.unit.len()
        + row.metric_type.len()
        + row.value_type.len()
        + row.detail_json.len()
        + row.service_name.len()
        + row.scope_name.len()
        + row.scope_version.len()
        + attrs_bytes(&row.resource_attrs)
        + attrs_bytes(&row.scope_attrs)
        + attrs_bytes(&row.attrs)
}

struct Context<'a> {
    metric: &'a Value,
    service: &'a str,
    resource_attrs: &'a [Attr],
    scope_name: &'a str,
    scope_version: &'a str,
    scope_attrs: &'a [Attr],
}

impl Context<'_> {
    fn base(&self, metric_type: &str, temporality: i32, is_monotonic: Option<bool>) -> MetricRow {
        MetricRow {
            name: str_field(self.metric, "name"),
            description: str_field(self.metric, "description"),
            unit: str_field(self.metric, "unit"),
            metric_type: metric_type.to_owned(),
            temporality,
            is_monotonic,
            start_time_unix_nano: 0,
            time_unix_nano: 0,
            value_type: String::new(),
            value_double: None,
            value_int: None,
            count: None,
            sum: None,
            min: None,
            max: None,
            detail_json: "{}".to_owned(),
            service_name: self.service.to_owned(),
            resource_attrs: self.resource_attrs.to_vec(),
            scope_name: self.scope_name.to_owned(),
            scope_version: self.scope_version.to_owned(),
            scope_attrs: self.scope_attrs.to_vec(),
            attrs: Vec::new(),
        }
    }
}

fn parse_number_points(
    ctx: &Context<'_>,
    points: &[Value],
    metric_type: &str,
    temporality: i32,
    is_monotonic: Option<bool>,
    limits: &ParseLimits,
) -> Result<Vec<MetricRow>, PandionError> {
    let mut rows = Vec::with_capacity(points.len());
    for point in points {
        let mut row = ctx.base(metric_type, temporality, is_monotonic);
        row.start_time_unix_nano = u64_field(point, "startTimeUnixNano");
        row.time_unix_nano = u64_field(point, "timeUnixNano");
        if let Some(value) = f64_of(get(point, "asDouble")) {
            "double".clone_into(&mut row.value_type);
            row.value_double = Some(value);
        } else if let Some(value) = i64_of(get(point, "asInt")) {
            "int".clone_into(&mut row.value_type);
            row.value_int = Some(value);
        }
        row.attrs = attributes_json(get(point, "attributes"), limits)?;
        rows.push(row);
    }
    Ok(rows)
}

fn buckets_json(value: Option<&Value>) -> Option<Value> {
    let value = value?;
    Some(serde_json::json!({
        "offset": i64_of(get(value, "offset")).unwrap_or(0),
        "bucketCounts": array_of(value, "bucketCounts").iter().map(|v| u64_of(Some(v)).unwrap_or(0)).collect::<Vec<_>>(),
    }))
}

/// Parse an OTLP/JSON `ExportMetricsServiceRequest`.
pub fn parse_metrics(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| PandionError::parse("otlp.json", 0))?;
    let mut rows = Vec::new();
    for resource_metrics in array_of(&root, "resourceMetrics") {
        let (service, resource_attrs) = resource_parts_json(resource_metrics, limits)?;
        for scope_metrics in array_of(resource_metrics, "scopeMetrics") {
            let (scope_name, scope_version, scope_attrs) =
                scope_parts_json(get(scope_metrics, "scope"), limits)?;
            for metric in array_of(scope_metrics, "metrics") {
                let ctx = Context {
                    metric,
                    service: &service,
                    resource_attrs: &resource_attrs,
                    scope_name: &scope_name,
                    scope_version: &scope_version,
                    scope_attrs: &scope_attrs,
                };
                if let Some(gauge) = get(metric, "gauge") {
                    let points = array_of(gauge, "dataPoints");
                    rows.extend(parse_number_points(&ctx, points, "gauge", 0, None, limits)?);
                } else if let Some(sum) = get(metric, "sum") {
                    let temporality = enum_field(sum, "aggregationTemporality", TEMPORALITIES);
                    let monotonic = bool_field(sum, "isMonotonic");
                    let points = array_of(sum, "dataPoints");
                    rows.extend(parse_number_points(
                        &ctx,
                        points,
                        "sum",
                        temporality,
                        monotonic,
                        limits,
                    )?);
                } else if let Some(histogram) = get(metric, "histogram") {
                    let temporality =
                        enum_field(histogram, "aggregationTemporality", TEMPORALITIES);
                    for point in array_of(histogram, "dataPoints") {
                        let mut row = ctx.base("histogram", temporality, None);
                        row.start_time_unix_nano = u64_field(point, "startTimeUnixNano");
                        row.time_unix_nano = u64_field(point, "timeUnixNano");
                        row.count = u64_of(get(point, "count"));
                        row.sum = f64_of(get(point, "sum"));
                        row.min = f64_of(get(point, "min"));
                        row.max = f64_of(get(point, "max"));
                        row.detail_json = serde_json::json!({
                            "bucketCounts": array_of(point, "bucketCounts").iter().map(|v| u64_of(Some(v)).unwrap_or(0)).collect::<Vec<_>>(),
                            "explicitBounds": array_of(point, "explicitBounds").iter().map(|v| f64_of(Some(v)).unwrap_or(0.0)).collect::<Vec<_>>(),
                            "flags": i64_of(get(point, "flags")).unwrap_or(0),
                        })
                        .to_string();
                        row.attrs = attributes_json(get(point, "attributes"), limits)?;
                        rows.push(row);
                    }
                } else if let Some(histogram) = get(metric, "exponentialHistogram") {
                    let temporality =
                        enum_field(histogram, "aggregationTemporality", TEMPORALITIES);
                    for point in array_of(histogram, "dataPoints") {
                        let mut row = ctx.base("exponential_histogram", temporality, None);
                        row.start_time_unix_nano = u64_field(point, "startTimeUnixNano");
                        row.time_unix_nano = u64_field(point, "timeUnixNano");
                        row.count = u64_of(get(point, "count"));
                        row.sum = f64_of(get(point, "sum"));
                        row.min = f64_of(get(point, "min"));
                        row.max = f64_of(get(point, "max"));
                        row.detail_json = serde_json::json!({
                            "scale": i64_of(get(point, "scale")).unwrap_or(0),
                            "zeroCount": u64_of(get(point, "zeroCount")).unwrap_or(0),
                            "zeroThreshold": f64_of(get(point, "zeroThreshold")).unwrap_or(0.0),
                            "positive": buckets_json(get(point, "positive")),
                            "negative": buckets_json(get(point, "negative")),
                            "flags": i64_of(get(point, "flags")).unwrap_or(0),
                        })
                        .to_string();
                        row.attrs = attributes_json(get(point, "attributes"), limits)?;
                        rows.push(row);
                    }
                } else if let Some(summary) = get(metric, "summary") {
                    for point in array_of(summary, "dataPoints") {
                        let mut row = ctx.base("summary", 0, None);
                        row.start_time_unix_nano = u64_field(point, "startTimeUnixNano");
                        row.time_unix_nano = u64_field(point, "timeUnixNano");
                        row.count = u64_of(get(point, "count"));
                        row.sum = f64_of(get(point, "sum"));
                        let quantiles: Vec<Value> = array_of(point, "quantileValues")
                            .iter()
                            .map(|q| {
                                serde_json::json!({
                                    "quantile": f64_of(get(q, "quantile")).unwrap_or(0.0),
                                    "value": f64_of(get(q, "value")).unwrap_or(0.0),
                                })
                            })
                            .collect();
                        row.detail_json = serde_json::json!({
                            "quantileValues": quantiles,
                            "flags": i64_of(get(point, "flags")).unwrap_or(0),
                        })
                        .to_string();
                        row.attrs = attributes_json(get(point, "attributes"), limits)?;
                        rows.push(row);
                    }
                }
            }
        }
    }
    split_batches(&rows, limits, metric_row_bytes, metrics_batch)
}
