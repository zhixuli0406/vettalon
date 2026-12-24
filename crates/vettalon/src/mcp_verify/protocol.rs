use serde::Deserialize;
use serde_json::Value;
use vettalon_contract::strict_json::parse_raw_with_limit;

use super::McpTransport;
use crate::audit::retest_package::mcp_receipt::Outcome;

const MAX_FRAME: usize = 8192;
const MAX_CAPTURE: usize = 64 * 1024;
use crate::audit::retest_package::mcp_receipt::MCP_PROTOCOL_VERSION;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StdioTranscript {
    stdout: String,
    server_exit: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpTranscript {
    replies: Vec<Response>,
    invalid_origin_status: u16,
    server_exit: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    status: u16,
    kind: String,
    body: String,
}

pub(super) struct Assessment {
    pub protocol: Outcome,
    pub origin: Option<Outcome>,
    pub reason: &'static str,
    pub http_statuses: Vec<u16>,
}

fn parse_frame(raw: &[u8], id: u64) -> Result<(), &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid_utf8_frame")?;
    let frame: Value = parse_raw_with_limit(text, MAX_FRAME).map_err(|_| "invalid_json_frame")?;
    let result = &frame["result"];
    if frame["jsonrpc"] != "2.0" || frame["id"] != id || frame.get("error").is_some() {
        return Err("invalid_jsonrpc_response");
    }
    if id == 1 {
        if result["protocolVersion"] != MCP_PROTOCOL_VERSION
            || !result["capabilities"]["tools"].is_object()
            || result["serverInfo"]["name"]
                .as_str()
                .is_none_or(str::is_empty)
            || !result["serverInfo"]["version"].is_string()
        {
            return Err("invalid_initialize_result");
        }
    } else if !result["tools"].as_array().is_some_and(|tools| {
        tools.iter().all(|tool| {
            tool["name"].as_str().is_some_and(|name| !name.is_empty())
                && tool["inputSchema"].is_object()
        })
    }) {
        return Err("invalid_tools_list");
    }
    Ok(())
}

fn stdio_frames(bytes: &[u8]) -> Result<(), &'static str> {
    let mut frames = bytes.split(|byte| *byte == b'\n');
    let (Some(first), Some(second), Some(b""), None) =
        (frames.next(), frames.next(), frames.next(), frames.next())
    else {
        return Err("invalid_stdio_framing");
    };
    parse_frame(first, 1)?;
    parse_frame(second, 2)
}

fn sse_frame(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let stream = std::str::from_utf8(bytes).map_err(|_| "invalid_utf8_event")?;
    let normalized = stream.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return Err("invalid_sse_line_ending");
    }
    let payload = normalized
        .strip_suffix("\n\n")
        .ok_or("incomplete_sse_frame")?;
    if payload.contains("\n\n") {
        return Err("unexpected_sse_frame");
    }
    let mut data = Vec::new();
    for line in payload.lines() {
        if let Some(fragment) = line.strip_prefix("data:") {
            data.push(fragment.strip_prefix(' ').unwrap_or(fragment));
        } else if line != "event: message" && !line.starts_with("id:") && !line.starts_with(':') {
            return Err("invalid_sse_field");
        }
    }
    if data.is_empty() {
        return Err("empty_sse_payload");
    }
    Ok(data.join("\n").into_bytes())
}

fn checked_response(response: &Response, id: u64) -> Result<(), &'static str> {
    if response.status != 200 {
        return Err("unexpected_http_response_status");
    }
    let bytes = hex::decode(&response.body).map_err(|_| "invalid_http_capture")?;
    if bytes.len() > MAX_FRAME {
        return Err("http_frame_too_large");
    }
    match response.kind.as_str() {
        "application/json" => parse_frame(&bytes, id),
        "text/event-stream" => parse_frame(&sse_frame(&bytes)?, id),
        _ => Err("unsupported_http_content_type"),
    }
}

fn http_protocol(replies: &[Response]) -> Result<(), &'static str> {
    let [initialize, notification, tools] = replies else {
        return Err("incomplete_http_exchange");
    };
    checked_response(initialize, 1)?;
    if notification.status != 202 || !notification.body.is_empty() {
        return Err("invalid_initialization_notification_response");
    }
    checked_response(tools, 2)
}

pub(super) fn assess(transport: McpTransport, capture: &[u8]) -> Result<Assessment, &'static str> {
    let text = std::str::from_utf8(capture).map_err(|_| "invalid_harness_output")?;
    let line = text
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .ok_or("invalid_harness_output")?;
    match transport {
        McpTransport::Stdio => {
            let record: StdioTranscript =
                parse_raw_with_limit(line, MAX_CAPTURE).map_err(|_| "invalid_harness_output")?;
            if record.server_exit != 0 {
                return Err("stdio_server_nonzero_exit");
            }
            let stdout = hex::decode(record.stdout).map_err(|_| "invalid_stdio_capture")?;
            stdio_frames(&stdout)?;
            Ok(Assessment {
                protocol: Outcome::Observed,
                origin: None,
                reason: "protocol_conformant",
                http_statuses: Vec::new(),
            })
        }
        McpTransport::LoopbackHttp => {
            let record: HttpTranscript =
                parse_raw_with_limit(line, MAX_CAPTURE).map_err(|_| "invalid_harness_output")?;
            if record.server_exit.is_some() {
                return Err("http_server_exited_during_assessment");
            }
            let mut statuses = record
                .replies
                .iter()
                .map(|reply| reply.status)
                .collect::<Vec<_>>();
            statuses.push(record.invalid_origin_status);
            let redirect = statuses.iter().any(|status| (300..400).contains(status));
            let origin = if record.invalid_origin_status == 403 {
                Outcome::Observed
            } else {
                Outcome::NotObserved
            };
            let (protocol, reason) = if redirect {
                (Outcome::NotObserved, "http_redirect_refused")
            } else {
                http_protocol(&record.replies)?;
                if origin == Outcome::NotObserved {
                    (Outcome::Observed, "invalid_origin_not_forbidden")
                } else {
                    (Outcome::Observed, "protocol_conformant")
                }
            };
            Ok(Assessment {
                protocol,
                origin: Some(origin),
                reason,
                http_statuses: statuses,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"test","version":"1"}}}"#;
    const TOOLS: &str = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#;

    #[test]
    fn stdio_rejects_noise_invalid_utf8_truncation_and_uncorrelated_ids() {
        let valid = format!("{INITIALIZE}\n{TOOLS}\n");
        assert!(stdio_frames(valid.as_bytes()).is_ok());
        for invalid in [
            format!("noise\n{valid}").into_bytes(),
            format!("{INITIALIZE}\n{TOOLS}").into_bytes(),
            format!("{INITIALIZE}\n{}\n", TOOLS.replace("\"id\":2", "\"id\":1")).into_bytes(),
            [valid.as_bytes(), &[0xff]].concat(),
        ] {
            assert!(stdio_frames(&invalid).is_err());
        }
        let event = format!("event: message\r\ndata: {TOOLS}\r\n\r\n");
        assert!(parse_frame(&sse_frame(event.as_bytes()).unwrap(), 2).is_ok());
        assert!(sse_frame(event.trim_end().as_bytes()).is_err());
    }
}
