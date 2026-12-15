//! Protobuf OTLP decoding into canonical rows and batches.

use pandion_core::PandionError;
use pandion_core::schema::{
    Attr, CanonicalBatch, LogRow, MetricRow, TraceRow, logs_batch, metrics_batch, traces_batch,
};
use prost::Message;

use crate::common::{
    ParseLimits, any_value_parts, attributes, attrs_bytes, check_input, service_name, split_batches,
};
use crate::proto;

fn id16(bytes: &[u8]) -> Result<[u8; 16], PandionError> {
    bytes
        .try_into()
        .map_err(|_| PandionError::parse("otlp.trace_id", 0))
}

fn id8(bytes: &[u8]) -> Result<[u8; 8], PandionError> {
    bytes
        .try_into()
        .map_err(|_| PandionError::parse("otlp.span_id", 0))
}

fn opt_id8(bytes: &[u8]) -> Result<Option<[u8; 8]>, PandionError> {
    if bytes.is_empty() {
        Ok(None)
    } else {
        id8(bytes).map(Some)
    }
}

fn opt_id16(bytes: &[u8]) -> Result<Option<[u8; 16]>, PandionError> {
    if bytes.is_empty() {
        Ok(None)
    } else {
        id16(bytes).map(Some)
    }
}

fn scope_parts(
    scope: &Option<proto::InstrumentationScope>,
    limits: &ParseLimits,
) -> Result<(String, String, Vec<Attr>), PandionError> {
    match scope {
        Some(scope) => Ok((
            scope.name.clone(),
            scope.version.clone(),
            attributes(&scope.attributes, limits)?,
        )),
        None => Ok((String::new(), String::new(), Vec::new())),
    }
}

fn resource_parts(
    resource: &Option<proto::Resource>,
    limits: &ParseLimits,
) -> Result<(String, Vec<Attr>), PandionError> {
    let attrs = match resource {
        Some(resource) => attributes(&resource.attributes, limits)?,
        None => Vec::new(),
    };
    let service = service_name(&attrs);
    Ok((service, attrs))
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

/// Parse an OTLP protobuf `ExportTraceServiceRequest`.
pub fn parse_traces(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let request = proto::ExportTraceServiceRequest::decode(bytes)
        .map_err(|_| PandionError::parse("otlp.protobuf", 0))?;
    let mut rows = Vec::new();
    for resource_spans in &request.resource_spans {
        let (service, resource_attrs) = resource_parts(&resource_spans.resource, limits)?;
        for scope_spans in &resource_spans.scope_spans {
            let (scope_name, scope_version, scope_attrs) = scope_parts(&scope_spans.scope, limits)?;
            for span in &scope_spans.spans {
                let status = span.status.as_ref();
                rows.push(TraceRow {
                    trace_id: id16(&span.trace_id)?,
                    span_id: id8(&span.span_id)?,
                    parent_span_id: opt_id8(&span.parent_span_id)?,
                    trace_state: span.trace_state.clone(),
                    name: span.name.clone(),
                    kind: span.kind,
                    start_time_unix_nano: span.start_time_unix_nano,
                    end_time_unix_nano: span.end_time_unix_nano,
                    status_code: status.map_or(0, |status| status.code),
                    status_message: status
                        .map_or_else(String::new, |status| status.message.clone()),
                    service_name: service.clone(),
                    resource_attrs: resource_attrs.clone(),
                    scope_name: scope_name.clone(),
                    scope_version: scope_version.clone(),
                    scope_attrs: scope_attrs.clone(),
                    attrs: attributes(&span.attributes, limits)?,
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

/// Parse an OTLP protobuf `ExportLogsServiceRequest`.
pub fn parse_logs(bytes: &[u8], limits: &ParseLimits) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let request = proto::ExportLogsServiceRequest::decode(bytes)
        .map_err(|_| PandionError::parse("otlp.protobuf", 0))?;
    let mut rows = Vec::new();
    for resource_logs in &request.resource_logs {
        let (service, resource_attrs) = resource_parts(&resource_logs.resource, limits)?;
        for scope_logs in &resource_logs.scope_logs {
            let (scope_name, scope_version, scope_attrs) = scope_parts(&scope_logs.scope, limits)?;
            for record in &scope_logs.log_records {
                let (body_type, body_value) = match &record.body {
                    Some(body) => {
                        let (kind, text) = any_value_parts(body);
                        (kind.as_str().to_owned(), text)
                    }
                    None => (String::new(), String::new()),
                };
                rows.push(LogRow {
                    time_unix_nano: record.time_unix_nano,
                    observed_time_unix_nano: record.observed_time_unix_nano,
                    severity_number: record.severity_number,
                    severity_text: record.severity_text.clone(),
                    body_type,
                    body_value,
                    service_name: service.clone(),
                    resource_attrs: resource_attrs.clone(),
                    scope_name: scope_name.clone(),
                    scope_version: scope_version.clone(),
                    scope_attrs: scope_attrs.clone(),
                    attrs: attributes(&record.attributes, limits)?,
                    trace_id: opt_id16(&record.trace_id)?,
                    span_id: opt_id8(&record.span_id)?,
                    flags: record.flags,
                    event_name: record.event_name.clone(),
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

struct MetricCtx<'a> {
    metric: &'a proto::Metric,
    service: &'a str,
    resource_attrs: &'a [Attr],
    scope_name: &'a str,
    scope_version: &'a str,
    scope_attrs: &'a [Attr],
}

impl MetricCtx<'_> {
    fn row(&self, metric_type: &str, temporality: i32, is_monotonic: Option<bool>) -> MetricRow {
        MetricRow {
            name: self.metric.name.clone(),
            description: self.metric.description.clone(),
            unit: self.metric.unit.clone(),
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

/// Parse an OTLP protobuf `ExportMetricsServiceRequest`.
pub fn parse_metrics(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    check_input(bytes, limits)?;
    let request = proto::ExportMetricsServiceRequest::decode(bytes)
        .map_err(|_| PandionError::parse("otlp.protobuf", 0))?;
    let mut rows = Vec::new();
    for resource_metrics in &request.resource_metrics {
        let (service, resource_attrs) = resource_parts(&resource_metrics.resource, limits)?;
        for scope_metrics in &resource_metrics.scope_metrics {
            let (scope_name, scope_version, scope_attrs) =
                scope_parts(&scope_metrics.scope, limits)?;
            for metric in &scope_metrics.metrics {
                let Some(data) = &metric.data else { continue };
                let ctx = MetricCtx {
                    metric,
                    service: &service,
                    resource_attrs: &resource_attrs,
                    scope_name: &scope_name,
                    scope_version: &scope_version,
                    scope_attrs: &scope_attrs,
                };
                match data {
                    proto::metric::Data::Gauge(gauge) => {
                        rows.extend(number_rows(
                            &ctx,
                            &gauge.data_points,
                            "gauge",
                            0,
                            None,
                            limits,
                        )?);
                    }
                    proto::metric::Data::Sum(sum) => {
                        rows.extend(number_rows(
                            &ctx,
                            &sum.data_points,
                            "sum",
                            sum.aggregation_temporality,
                            Some(sum.is_monotonic),
                            limits,
                        )?);
                    }
                    proto::metric::Data::Histogram(histogram) => {
                        for point in &histogram.data_points {
                            let mut row =
                                ctx.row("histogram", histogram.aggregation_temporality, None);
                            row.start_time_unix_nano = point.start_time_unix_nano;
                            row.time_unix_nano = point.time_unix_nano;
                            row.count = Some(point.count);
                            row.sum = point.sum;
                            row.min = point.min;
                            row.max = point.max;
                            row.detail_json = serde_json::json!({
                                "bucketCounts": point.bucket_counts,
                                "explicitBounds": point.explicit_bounds,
                                "flags": point.flags,
                            })
                            .to_string();
                            row.attrs = attributes(&point.attributes, limits)?;
                            rows.push(row);
                        }
                    }
                    proto::metric::Data::ExponentialHistogram(histogram) => {
                        for point in &histogram.data_points {
                            let mut row = ctx.row(
                                "exponential_histogram",
                                histogram.aggregation_temporality,
                                None,
                            );
                            row.start_time_unix_nano = point.start_time_unix_nano;
                            row.time_unix_nano = point.time_unix_nano;
                            row.count = Some(point.count);
                            row.sum = point.sum;
                            row.min = point.min;
                            row.max = point.max;
                            let buckets = |b: &Option<proto::Buckets>| {
                                b.as_ref().map(|b| {
                                    serde_json::json!({
                                        "offset": b.offset,
                                        "bucketCounts": b.bucket_counts,
                                    })
                                })
                            };
                            row.detail_json = serde_json::json!({
                                "scale": point.scale,
                                "zeroCount": point.zero_count,
                                "zeroThreshold": point.zero_threshold,
                                "positive": buckets(&point.positive),
                                "negative": buckets(&point.negative),
                                "flags": point.flags,
                            })
                            .to_string();
                            row.attrs = attributes(&point.attributes, limits)?;
                            rows.push(row);
                        }
                    }
                    proto::metric::Data::Summary(summary) => {
                        for point in &summary.data_points {
                            let mut row = ctx.row("summary", 0, None);
                            row.start_time_unix_nano = point.start_time_unix_nano;
                            row.time_unix_nano = point.time_unix_nano;
                            row.count = Some(point.count);
                            row.sum = Some(point.sum);
                            let quantiles: Vec<serde_json::Value> = point
                                .quantile_values
                                .iter()
                                .map(|q| {
                                    serde_json::json!({
                                        "quantile": q.quantile,
                                        "value": q.value,
                                    })
                                })
                                .collect();
                            row.detail_json = serde_json::json!({
                                "quantileValues": quantiles,
                                "flags": point.flags,
                            })
                            .to_string();
                            row.attrs = attributes(&point.attributes, limits)?;
                            rows.push(row);
                        }
                    }
                }
            }
        }
    }
    split_batches(&rows, limits, metric_row_bytes, metrics_batch)
}

fn number_rows(
    ctx: &MetricCtx<'_>,
    points: &[proto::NumberDataPoint],
    metric_type: &str,
    temporality: i32,
    is_monotonic: Option<bool>,
    limits: &ParseLimits,
) -> Result<Vec<MetricRow>, PandionError> {
    let mut rows = Vec::with_capacity(points.len());
    for point in points {
        let mut row = ctx.row(metric_type, temporality, is_monotonic);
        row.start_time_unix_nano = point.start_time_unix_nano;
        row.time_unix_nano = point.time_unix_nano;
        match &point.value {
            Some(proto::number_data_point::Value::AsDouble(v)) => {
                "double".clone_into(&mut row.value_type);
                row.value_double = Some(*v);
            }
            Some(proto::number_data_point::Value::AsInt(v)) => {
                "int".clone_into(&mut row.value_type);
                row.value_int = Some(*v);
            }
            None => {}
        }
        row.attrs = attributes(&point.attributes, limits)?;
        rows.push(row);
    }
    Ok(rows)
}
