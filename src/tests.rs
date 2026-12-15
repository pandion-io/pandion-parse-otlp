use pandion_core::schema::{logs_schema, metrics_schema, traces_schema};
use pandion_core::{ErrorKind, Signal};
use prost::Message as _;

use crate::common::{ParseLimits, WireFormat};
use crate::proto;
use crate::{
    parse, parse_logs_json, parse_logs_protobuf, parse_metrics_json, parse_metrics_protobuf,
    parse_traces_json, parse_traces_protobuf,
};

fn any_string(text: &str) -> proto::AnyValue {
    proto::AnyValue {
        value: Some(proto::AnyValueValue::StringValue(text.to_owned())),
    }
}

fn kv(key: &str, value: proto::AnyValue) -> proto::KeyValue {
    proto::KeyValue {
        key: key.to_owned(),
        value: Some(value),
    }
}

fn trace_request(spans: usize) -> proto::ExportTraceServiceRequest {
    let spans = (0..spans)
        .map(|index| proto::Span {
            trace_id: vec![1; 16],
            span_id: vec![(index as u8) + 2; 8],
            trace_state: String::new(),
            parent_span_id: if index == 0 { vec![] } else { vec![9; 8] },
            name: format!("span-{index}"),
            kind: 2,
            start_time_unix_nano: 100,
            end_time_unix_nano: 200,
            attributes: vec![
                kv("http.method", any_string("GET")),
                kv(
                    "http.status",
                    proto::AnyValue {
                        value: Some(proto::AnyValueValue::IntValue(200)),
                    },
                ),
            ],
            dropped_attributes_count: 0,
            events: Vec::new(),
            dropped_events_count: 0,
            links: Vec::new(),
            dropped_links_count: 0,
            status: Some(proto::Status {
                message: "ok".to_owned(),
                code: 1,
            }),
            flags: 0,
        })
        .collect();
    proto::ExportTraceServiceRequest {
        resource_spans: vec![proto::ResourceSpans {
            resource: Some(proto::Resource {
                attributes: vec![kv("service.name", any_string("checkout"))],
                dropped_attributes_count: 0,
            }),
            scope_spans: vec![proto::ScopeSpans {
                scope: Some(proto::InstrumentationScope {
                    name: "lib".to_owned(),
                    version: "1.0".to_owned(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                spans,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

fn logs_request() -> proto::ExportLogsServiceRequest {
    proto::ExportLogsServiceRequest {
        resource_logs: vec![proto::ResourceLogs {
            resource: Some(proto::Resource {
                attributes: vec![kv("service.name", any_string("api"))],
                dropped_attributes_count: 0,
            }),
            scope_logs: vec![proto::ScopeLogs {
                scope: Some(proto::InstrumentationScope {
                    name: "logger".to_owned(),
                    version: String::new(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                log_records: vec![proto::LogRecord {
                    time_unix_nano: 10,
                    severity_number: 9,
                    severity_text: "INFO".to_owned(),
                    body: Some(any_string("hello")),
                    attributes: vec![kv("k", any_string("v"))],
                    dropped_attributes_count: 0,
                    flags: 0,
                    trace_id: vec![4; 16],
                    span_id: vec![5; 8],
                    observed_time_unix_nano: 11,
                    event_name: "evt".to_owned(),
                }],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

fn metrics_request() -> proto::ExportMetricsServiceRequest {
    let number = |value: proto::number_data_point::Value| proto::NumberDataPoint {
        attributes: vec![kv("k", any_string("v"))],
        start_time_unix_nano: 1,
        time_unix_nano: 2,
        value: Some(value),
        exemplars: Vec::new(),
        flags: 0,
    };
    proto::ExportMetricsServiceRequest {
        resource_metrics: vec![proto::ResourceMetrics {
            resource: Some(proto::Resource {
                attributes: vec![kv("service.name", any_string("api"))],
                dropped_attributes_count: 0,
            }),
            scope_metrics: vec![proto::ScopeMetrics {
                scope: Some(proto::InstrumentationScope {
                    name: "meter".to_owned(),
                    version: String::new(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                metrics: vec![
                    proto::Metric {
                        name: "gauge.metric".to_owned(),
                        description: "g".to_owned(),
                        unit: "1".to_owned(),
                        data: Some(proto::metric::Data::Gauge(proto::Gauge {
                            data_points: vec![number(proto::number_data_point::Value::AsDouble(
                                1.5,
                            ))],
                        })),
                        metadata: Vec::new(),
                    },
                    proto::Metric {
                        name: "sum.metric".to_owned(),
                        description: String::new(),
                        unit: "ms".to_owned(),
                        data: Some(proto::metric::Data::Sum(proto::Sum {
                            data_points: vec![number(proto::number_data_point::Value::AsInt(7))],
                            aggregation_temporality: 2,
                            is_monotonic: true,
                        })),
                        metadata: Vec::new(),
                    },
                    proto::Metric {
                        name: "hist.metric".to_owned(),
                        description: String::new(),
                        unit: "s".to_owned(),
                        data: Some(proto::metric::Data::Histogram(proto::Histogram {
                            data_points: vec![proto::HistogramDataPoint {
                                attributes: Vec::new(),
                                start_time_unix_nano: 1,
                                time_unix_nano: 2,
                                count: 3,
                                sum: Some(4.0),
                                bucket_counts: vec![1, 2],
                                explicit_bounds: vec![1.0],
                                exemplars: Vec::new(),
                                flags: 0,
                                min: Some(0.5),
                                max: Some(2.0),
                            }],
                            aggregation_temporality: 1,
                        })),
                        metadata: Vec::new(),
                    },
                ],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

#[test]
fn trailing_garbage_is_rejected() {
    let mut bytes = trace_request(1).encode_to_vec();
    bytes.push(0xff);
    bytes.push(0xff);
    assert!(parse_traces_protobuf(&bytes, &ParseLimits::default()).is_err());
}

#[test]
fn protobuf_traces_decode_to_canonical_batch() {
    let bytes = trace_request(1).encode_to_vec();
    let batches = parse_traces_protobuf(&bytes, &ParseLimits::default()).expect("parse");
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].signal, Signal::Traces);
    assert_eq!(batches[0].schema_version, 1);
    assert_eq!(batches[0].num_rows(), 1);
    assert_eq!(
        batches[0].rows.schema().fields().len(),
        traces_schema().fields().len()
    );
}

#[test]
fn protobuf_traces_split_by_record_limit() {
    let bytes = trace_request(5).encode_to_vec();
    let limits = ParseLimits {
        max_records_per_batch: 2,
        ..ParseLimits::default()
    };
    let batches = parse_traces_protobuf(&bytes, &limits).expect("parse");
    let counts: Vec<usize> = batches.iter().map(|b| b.num_rows()).collect();
    assert_eq!(counts, vec![2, 2, 1]);
}

#[test]
fn protobuf_logs_and_metrics_decode() {
    let logs = parse_logs_protobuf(&logs_request().encode_to_vec(), &ParseLimits::default())
        .expect("logs");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].num_rows(), 1);
    assert_eq!(
        logs[0].rows.schema().fields().len(),
        logs_schema().fields().len()
    );

    let metrics =
        parse_metrics_protobuf(&metrics_request().encode_to_vec(), &ParseLimits::default())
            .expect("metrics");
    assert_eq!(metrics.iter().map(|b| b.num_rows()).sum::<usize>(), 3);
    assert_eq!(
        metrics[0].rows.schema().fields().len(),
        metrics_schema().fields().len()
    );
}

#[test]
fn json_traces_logs_metrics_decode() {
    let traces = parse_traces_json(
        br#"{
          "resourceSpans": [{
            "resource": {"attributes": [
              {"key": "service.name", "value": {"stringValue": "api"}}
            ]},
            "scopeSpans": [{
              "scope": {"name": "lib", "version": "1"},
              "spans": [{
                "traceId": "0102030405060708090a0b0c0d0e0f10",
                "spanId": "0102030405060708",
                "name": "GET /",
                "kind": "SPAN_KIND_SERVER",
                "startTimeUnixNano": "100",
                "endTimeUnixNano": "200",
                "attributes": [
                  {"key": "http.status", "value": {"intValue": "200"}},
                  {"key": "ok", "value": {"boolValue": true}}
                ],
                "status": {"code": "STATUS_CODE_OK"}
              }]
            }]
          }]
        }"#,
        &ParseLimits::default(),
    )
    .expect("traces json");
    assert_eq!(traces.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    let logs = parse_logs_json(
        br#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"10","severityNumber":"SEVERITY_NUMBER_INFO","severityText":"INFO","body":{"stringValue":"hello"},"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708"}]}]}]}"#,
        &ParseLimits::default(),
    )
    .expect("logs json");
    assert_eq!(logs[0].num_rows(), 1);

    let metrics = parse_metrics_json(
        br#"{"resourceMetrics":[{"resource":{"attributes":[]},"scopeMetrics":[{"metrics":[{"name":"m","unit":"1","sum":{"aggregationTemporality":"AGGREGATION_TEMPORALITY_CUMULATIVE","isMonotonic":true,"dataPoints":[{"timeUnixNano":"2","startTimeUnixNano":"1","asInt":"5","attributes":[]}]}}]}]}]}"#,
        &ParseLimits::default(),
    )
    .expect("metrics json");
    assert_eq!(metrics[0].num_rows(), 1);
}

#[test]
fn unified_parse_dispatch_works() {
    let bytes = trace_request(1).encode_to_vec();
    let batches = parse(
        Signal::Traces,
        WireFormat::Protobuf,
        &bytes,
        &ParseLimits::default(),
    )
    .expect("dispatch");
    assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);
    let err = parse(
        Signal::Traces,
        WireFormat::Json,
        b"not json",
        &ParseLimits::default(),
    )
    .expect_err("invalid json");
    assert_eq!(err.kind(), ErrorKind::Parse);
}

#[test]
fn limits_are_enforced() {
    let bytes = trace_request(1).encode_to_vec();
    let tiny = ParseLimits {
        max_input_bytes: 1,
        ..ParseLimits::default()
    };
    let err = parse_traces_protobuf(&bytes, &tiny).expect_err("limit");
    assert_eq!(err.kind(), ErrorKind::Limit);

    let attr_limit = ParseLimits {
        max_attributes_per_record: 1,
        ..ParseLimits::default()
    };
    let err = parse_traces_protobuf(&bytes, &attr_limit).expect_err("attr limit");
    assert_eq!(err.kind(), ErrorKind::Limit);

    let malformed = [0xff, 0xff];
    let err = parse_traces_protobuf(&malformed, &ParseLimits::default()).expect_err("malformed");
    assert_eq!(err.kind(), ErrorKind::Parse);
}
