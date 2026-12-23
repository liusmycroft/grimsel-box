//! What actually happened after an admitted effect.

use std::net::SocketAddr;
use std::path::Path;

use crate::request::FsOperation;

/// How much of a message actually left, and whether that count can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The whole prepared message was accepted and flushed.
    Completed {
        /// Bytes delivered.
        bytes: usize,
    },
    /// A non-zero prefix was accepted before the write failed.
    Partial {
        /// Bytes accepted before the failure.
        accepted_bytes: usize,
    },
    /// The write failed before any bytes were accepted.
    Failed,
    /// Delivery became uncertain after this many bytes were accepted.
    Indeterminate {
        /// Bytes accepted before certainty was lost.
        accepted_bytes: usize,
    },
}

impl Delivery {
    /// Bytes that reached the operating system, whether or not delivery was certain.
    #[must_use]
    pub fn accepted_bytes(self) -> usize {
        match self {
            Delivery::Completed { bytes } => bytes,
            Delivery::Partial { accepted_bytes } | Delivery::Indeterminate { accepted_bytes } => {
                accepted_bytes
            }
            Delivery::Failed => 0,
        }
    }

    /// Whether the whole message is known to have been delivered.
    #[must_use]
    pub fn is_complete(self) -> bool {
        matches!(self, Delivery::Completed { .. })
    }
}

/// How a filesystem operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsResult {
    /// The operation completed and its whole effect has happened.
    Completed,
    /// A descriptor was issued; the transfer it enables has not happened yet.
    DescriptorIssued,
    /// The operation was attempted and its effect did not happen.
    Failed,
    /// The operation was admitted and ended with no terminal outcome recorded.
    Indeterminate,
}

impl FsResult {
    /// The `FsResponseResult` eid a response event carries on `output.result`, or
    /// `None` for a failure, which selects the `error` event kind and reaches no
    /// field. The schema declares no `"failed"` eid, and this signature is what
    /// keeps one out of history.
    pub(crate) fn response_result(self) -> Option<&'static str> {
        match self {
            FsResult::Completed => Some("completed"),
            FsResult::DescriptorIssued => Some("descriptor_issued"),
            FsResult::Indeterminate => Some("indeterminate"),
            FsResult::Failed => None,
        }
    }
}

/// One completed effect, submitted to policy as history.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Outcome<'a> {
    /// An upstream socket attempt resolved.
    Connect {
        /// The logical destination host.
        host: &'a str,
        /// The logical destination port.
        port: u16,
        /// The pinned address the attempt used.
        address: SocketAddr,
        /// Whether the socket opened or may have opened, recorded as `output.connected`; false
        /// only for a connect that definitely failed.
        connected: bool,
    },
    /// A permitted host failed to resolve, so no socket opened (`net:connect::response`, no
    /// address, `output.connected` false).
    Unresolved {
        /// The logical destination host.
        host: &'a str,
        /// The logical destination port.
        port: u16,
    },
    /// One HTTP exchange ended (`http:request::response`), at reply time or when no reply came.
    Http {
        /// The logical destination host.
        host: &'a str,
        /// The logical destination port.
        port: u16,
        /// The request method.
        method: &'a str,
        /// The request path, without its query.
        path: &'a str,
        /// How much of the request left.
        delivery: Delivery,
        /// The upstream's reply status, or `None` when no reply arrived.
        status: Option<u16>,
        /// Whether the gateway decrypted a TLS exchange. `false` for plain HTTP.
        intercepted: bool,
        /// Whether this is a WebSocket handshake, which `websocket:connect` decides.
        websocket: bool,
    },
    /// A resolved command line finished (`shell:exec::response`).
    ///
    /// The response names the same action whose request was authorized, so a rule can
    /// join a `shell:exec::request` to its own response and to no other.
    ShellRun {
        /// The command that ran.
        command: &'a str,
        /// The program that ran, as resolved.
        program: &'a str,
        /// The arguments it ran with, without the program.
        args: &'a [String],
        /// The working directory it ran in.
        cwd: &'a str,
        /// Its reported exit status.
        status: i32,
    },
    /// A host binary finished (`shell:spawn::response`).
    ShellSpawn {
        /// The command that ran.
        command: &'a str,
        /// The program that ran, as resolved.
        program: &'a str,
        /// The absolute path of the binary that executed.
        program_path: &'a str,
        /// Exact credential path spellings this leaf received.
        credential_reads: &'a [String],
        /// The arguments it ran with, without the program.
        args: &'a [String],
        /// The working directory it ran in.
        cwd: &'a str,
        /// Its reported exit status.
        status: i32,
    },
    /// A filesystem effect finished.
    Fs {
        /// The canonicalized target path.
        path: &'a Path,
        /// The exact operation performed. It selects the same granular action whose
        /// `request` was authorized, so a rule can correlate the two.
        operation: FsOperation,
        /// How the operation ended.
        result: FsResult,
    },
    /// One terminal or indeterminate MCP call (`mcp:call::response` or `mcp:call::error`).
    Mcp {
        /// The MCP server name, from the operator's file.
        server: &'a str,
        /// The JSON-RPC method — an act method only (`tools/call`, `resources/read`, `prompts/get`).
        /// Enumeration (`*/list`) and description-only methods raise no response leg, so they never
        /// reach here.
        method: &'a str,
        /// The tool a `tools/call` named, if any.
        tool: Option<&'a str>,
        /// The prompt a `prompts/get` named, if any.
        prompt: Option<&'a str>,
        /// The resource uri a `resources/read` named, if any.
        uri: Option<&'a str>,
        /// Whether the upstream call failed (HTTP status `>= 400`, JSON-RPC top-level `error`,
        /// `result.isError == true`, or a malformed/incomplete non-result reply), selecting
        /// `mcp:call::error`.
        is_error: bool,
        /// Normalized reply outcome on `mcp:call::response` (`output.outcome`).
        outcome: Option<&'a str>,
        /// Lowercase hex SHA-256 digest of the response content (`output.content_sha256`).
        content_sha256: Option<&'a str>,
        /// Optional non-empty scope string on `mcp:call::response` (`output.scope`).
        scope: Option<&'a str>,
    },
}

/// Generic output metadata extracted from a successful JSON-RPC MCP reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpReplyOutput {
    /// Normalized outcome string (`result.structuredContent.status` when non-empty, else `"ok"`).
    pub outcome: String,
    /// Lowercase 64-hex SHA-256 digest (`result.structuredContent.content_sha256` when valid
    /// 64-character hex, otherwise SHA-256 over serialized `result`).
    pub content_sha256: String,
    /// Optional non-empty trimmed scope string from `result.structuredContent.scope`.
    pub scope: Option<String>,
}

/// The per-tool `::response` an allowed `tools/call` owes, from `refine_tool_call` to `record_tool_response`.
#[must_use = "a dropped pending tool response is a `::response` that history never sees"]
pub struct PendingToolResponse(pub(crate) Box<PendingToolResponseData>);

pub(crate) struct PendingToolResponseData {
    pub(crate) request_id: crate::RequestId,
    pub(crate) identity: crate::schema::ActionIdentity,
    pub(crate) input: dogwood_language::Value,
    /// The request-selected schema, retained while another source may become active.
    pub(crate) output_schema: std::sync::Arc<crate::mcp_input::ToolInputs>,
    /// The full composed Cedar schema source under which this request was validated.
    pub(crate) source_schema: std::sync::Arc<str>,
}

impl std::fmt::Debug for PendingToolResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingToolResponse")
            .field("identity", &self.0.identity)
            .finish_non_exhaustive()
    }
}

/// How one MCP tool call ended, recorded on its own `::response` as `output.reply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpReply {
    /// The server answered with a result that does not report an error.
    Result,
    /// The server answered with a result that sets `isError`.
    ToolError,
    /// The server answered with a JSON-RPC error.
    ProtocolError,
    /// The client cancelled the call.
    Cancelled,
    /// The call's end is uncertain: its connection ended, the reply was not read, or the reply only
    /// accepted an MCP task.
    Indeterminate,
}

impl McpReply {
    /// The value a JSON-RPC reply to a `tools/call` reports.
    ///
    /// Only a `result` that is an object, with an `isError` that is absent or a boolean, is a
    /// `Result` or a `ToolError`. A result that only accepts an MCP task or has a `resultType` other
    /// than `complete`, and any other shape, is `Indeterminate`, so it cannot satisfy a precondition
    /// that requires `result`.
    #[must_use]
    pub fn of_reply(reply: &serde_json::Value) -> Self {
        if reply.get("error").is_some() {
            return Self::ProtocolError;
        }
        let Some(serde_json::Value::Object(result)) = reply.get("result") else {
            return Self::Indeterminate;
        };
        // A task's result arrives later, through `tasks/result`, and any `resultType` but
        // `complete` (such as `input_required`) is not the call's answer; Box records neither.
        if result.contains_key("task")
            || result
                .get("resultType")
                .is_some_and(|kind| kind.as_str() != Some("complete"))
        {
            return Self::Indeterminate;
        }
        match result.get("isError") {
            None | Some(serde_json::Value::Bool(false)) => Self::Result,
            Some(serde_json::Value::Bool(true)) => Self::ToolError,
            Some(_) => Self::Indeterminate,
        }
    }

    /// Every value, as a rule spells it on `output.reply`.
    pub(crate) const VALUES: [&'static str; 5] = [
        "result",
        "tool_error",
        "protocol_error",
        "cancelled",
        "indeterminate",
    ];

    /// The value as `output.reply` records it, which is also how a log record spells it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.eid()
    }

    /// The value as `output.reply` records it.
    pub(crate) fn eid(self) -> &'static str {
        match self {
            Self::Result => "result",
            Self::ToolError => "tool_error",
            Self::ProtocolError => "protocol_error",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Whether this reply represents an upstream tool or protocol error.
    #[must_use]
    pub fn is_error(self) -> bool {
        matches!(self, Self::ToolError | Self::ProtocolError)
    }

    /// Extracts generic [`McpReplyOutput`] metadata from a successful JSON-RPC MCP reply.
    ///
    /// `outcome` takes `result.structuredContent.status` when it is a non-empty string, and `"ok"`
    /// otherwise. `content_sha256` uses `result.structuredContent.content_sha256` (lowercased) when
    /// it is a valid 64-character ASCII hexadecimal digest, otherwise computes the lowercase hex
    /// SHA-256 digest of the serialized `result` object (falling back to the full reply JSON if
    /// `result` is absent). `scope` takes `result.structuredContent.scope` when it is a non-empty
    /// string after trimming whitespace.
    #[must_use]
    pub fn extract_output(reply: &serde_json::Value) -> McpReplyOutput {
        extract_mcp_reply_output(reply)
    }
}

/// Whether a JSON-RPC reply frame is structurally malformed (non-object `result`, missing
/// `result`/`error`, or non-boolean `isError`) rather than a valid async MCP task response.
#[cfg(feature = "egress-adapter")]
pub(crate) fn is_malformed_mcp_reply(reply: &serde_json::Value) -> bool {
    if reply.get("error").is_some() {
        return false;
    }
    let Some(serde_json::Value::Object(result)) = reply.get("result") else {
        return true;
    };
    if result.contains_key("task")
        || result
            .get("resultType")
            .is_some_and(|kind| kind.as_str() != Some("complete"))
    {
        return false;
    }
    !matches!(
        result.get("isError"),
        None | Some(serde_json::Value::Bool(_))
    )
}

/// Extracts generic [`McpReplyOutput`] metadata from a successful JSON-RPC MCP reply.
pub(crate) fn extract_mcp_reply_output(reply: &serde_json::Value) -> McpReplyOutput {
    let outcome = reply
        .pointer("/result/structuredContent/status")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|status| !status.is_empty())
        .unwrap_or("ok")
        .to_string();
    let content_sha256 = reply
        .pointer("/result/structuredContent/content_sha256")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| {
            let payload = reply.get("result").unwrap_or(reply);
            let bytes = serde_json::to_vec(payload).unwrap_or_default();
            dbox_proto::sha256_hex(&bytes)
        });
    let scope = reply
        .pointer("/result/structuredContent/scope")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    McpReplyOutput {
        outcome,
        content_sha256,
        scope,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extract_output_reads_scope_and_explicit_hex_sha256_with_fallback() {
        let explicit_upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let reply = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [],
                "structuredContent": {
                    "status": "approved",
                    "scope": "  release:prod/us-east  ",
                    "content_sha256": explicit_upper
                }
            }
        });
        let extracted = McpReply::extract_output(&reply);
        assert_eq!(extracted.outcome, "approved");
        assert_eq!(
            extracted.content_sha256,
            explicit_upper.to_ascii_lowercase()
        );
        assert_eq!(extracted.scope.as_deref(), Some("release:prod/us-east"));

        // Trimmed status normalizes whitespace around a non-empty outcome.
        let padded_status = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "result": {
                "content": [],
                "structuredContent": {
                    "status": " passed "
                }
            }
        });
        assert_eq!(McpReply::extract_output(&padded_status).outcome, "passed");

        // Invalid hex or empty/whitespace/non-string status and scope fall back cleanly.
        for bad_reply in [
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [{"type": "text", "text": "ok"}],
                    "structuredContent": {
                        "status": "   ",
                        "scope": "   ",
                        "content_sha256": "not-64-hex"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "content": [{"type": "text", "text": "ok"}],
                    "structuredContent": {
                        "scope": 123,
                        "content_sha256": "g".repeat(64)
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "content": [{"type": "text", "text": "ok"}]
                }
            }),
        ] {
            let expected_fallback = dbox_proto::sha256_hex(
                &serde_json::to_vec(bad_reply.get("result").unwrap()).unwrap(),
            );
            let out = McpReply::extract_output(&bad_reply);
            assert_eq!(out.outcome, "ok");
            assert_eq!(out.content_sha256, expected_fallback);
            assert_eq!(out.scope, None);
        }
    }
}
